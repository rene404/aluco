"""OPNsense: Adapter, TLS-Fingerprint (echter HTTPS-Server), Trennen/Freigeben, Dashboard."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from aluco.adapters.base import AdapterError
from aluco.adapters.opnsense import OPNsense, OPNsenseClient, normalize_pin
from aluco.config import ConfigError, firewall_settings_from_env
from aluco.engine import Engine
from aluco.incidents import TransitionError
from aluco.model import (
    BlockOrigin,
    BlockState,
    Device,
    DeviceSighting,
    IncidentStatus,
    TrustLevel,
    utcnow,
)
from aluco.quarantine import QuarantineError, disconnect, release, resync
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, MAC_A, MAC_B, T0


class FakeClient:
    def __init__(self, responses: dict[str, Any] | None = None) -> None:
        self.calls: list[tuple[str, str, Any]] = []
        self.responses = responses or {}

    def request(self, method: str, path: str, body: Any = None) -> Any:
        self.calls.append((method, path, body))
        for prefix, resp in self.responses.items():
            if path.startswith(prefix):
                if isinstance(resp, Exception):
                    raise resp
                return resp
        return {"status": "done"}


# --- Adapter -----------------------------------------------------------------------


ALIAS_UUID = "44d21bc7-fceb-4795-b330-f4dc84e15687"


class OPNsenseSim:
    """Bildet alias_util und die Alias-Konfiguration nach – inklusive des OPNsense-Fehlers,
    dass eine IP an Position 0 bei erneutem add doppelt in die Konfiguration kommt
    (AliasUtilController: ``if (!array_search(...))``). Verhalten an OPNsense 26.7 geprüft."""

    def __init__(self) -> None:
        self.config: list[str] = []  # <content> in config.xml, Reihenfolge zählt
        self.table: set[str] = set()  # pf-Tabelle
        self.calls: list[tuple[str, str, Any]] = []

    def request(self, method: str, path: str, body: Any = None) -> Any:
        self.calls.append((method, path, body))
        if path.startswith("/api/firewall/alias_util/add/"):
            ip = body["address"]
            if not (self.config.index(ip) if ip in self.config else False):  # wie PHP
                self.config.append(ip)
            self.table.add(ip)
            return {"status": "done"}
        if path.startswith("/api/firewall/alias_util/delete/"):
            ip = body["address"]
            if ip in self.config:
                self.config.remove(ip)  # nur ein Vorkommen
            self.table.discard(ip)
            return {"status": "done"}
        if path.startswith("/api/firewall/alias_util/list/"):
            return {"rows": [{"ip": ip} for ip in sorted(self.table)]}
        if path.startswith("/api/firewall/alias/getAliasUUID/"):
            return {"uuid": ALIAS_UUID}
        if path == f"/api/firewall/alias/getItem/{ALIAS_UUID}":
            content = {ip: {"value": ip, "selected": 1} for ip in self.config}
            content["bogons"] = {"value": "bogons", "selected": 0}
            return {"alias": {"content": content}}
        raise AssertionError(path)


def test_block_unblock_and_list() -> None:
    sim = OPNsenseSim()
    fw = OPNsense(sim)
    fw.block("192.0.2.10")
    assert sim.calls[-1] == (
        "POST",
        "/api/firewall/alias_util/add/aluco_quarantine",
        {"address": "192.0.2.10"},
    )
    assert fw.blocked() == {"192.0.2.10"}
    fw.unblock("192.0.2.10")
    assert ("POST", "/api/firewall/alias_util/delete/aluco_quarantine") in {
        c[:2] for c in sim.calls
    }
    assert fw.blocked() == set() and sim.config == []


def test_listed_includes_addresses_that_are_only_saved() -> None:
    sim = OPNsenseSim()
    sim.config, sim.table = ["192.0.2.10"], {"192.0.2.11"}
    fw = OPNsense(sim)
    assert fw.blocked() == {"192.0.2.11"}
    assert fw.listed() == {"192.0.2.10", "192.0.2.11"}


def test_list_skips_garbage() -> None:
    fw = OPNsense(
        FakeClient(
            {"/api/firewall/alias_util/list/": {"rows": [{"ip": "192.0.2.10/32"}, {"ip": "x"}]}}
        )
    )
    assert fw.blocked() == {"192.0.2.10"}


def test_double_block_does_not_survive_release() -> None:
    """Zweimal trennen, einmal freigeben → auch in der gespeicherten Konfiguration frei."""
    sim = OPNsenseSim()
    fw = OPNsense(sim)
    fw.block("192.0.2.10")
    fw.block("192.0.2.10")
    assert sim.config == ["192.0.2.10"]
    fw.unblock("192.0.2.10")
    assert sim.config == [] and sim.table == set()


def test_release_cleans_up_existing_duplicates() -> None:
    """Doppelte Einträge, die schon in OPNsense stehen (z. B. von Hand), werden ganz entfernt."""
    sim = OPNsenseSim()
    sim.config = ["192.0.2.10", "192.0.2.10", "192.0.2.11"]
    sim.table = {"192.0.2.10", "192.0.2.11"}
    OPNsense(sim).unblock("192.0.2.10")
    assert sim.config == ["192.0.2.11"] and sim.table == {"192.0.2.11"}


def test_block_restores_pf_table_when_only_in_config() -> None:
    sim = OPNsenseSim()
    sim.config = ["192.0.2.10"]  # pf-Tabelle leer, z. B. nach Fehler
    OPNsense(sim).block("192.0.2.10")
    assert sim.table == {"192.0.2.10"}


def test_unblock_gives_up_if_entry_stays() -> None:
    class Stuck(OPNsenseSim):
        def request(self, method: str, path: str, body: Any = None) -> Any:
            if path.startswith("/api/firewall/alias_util/delete/"):
                return {"status": "done"}
            return super().request(method, path, body)

    sim = Stuck()
    sim.config = ["192.0.2.10"]
    with pytest.raises(AdapterError, match="bleibt"):
        OPNsense(sim).unblock("192.0.2.10")


def test_missing_alias_is_reported() -> None:
    fw = OPNsense(FakeClient({"/api/firewall/alias/getAliasUUID/": {"uuid": ""}}))
    with pytest.raises(AdapterError, match="nicht gefunden"):
        fw.unblock("192.0.2.10")


def test_block_rejects_bad_input_and_failures() -> None:
    fw = OPNsense(
        FakeClient(
            {
                "/api/firewall/alias_util/add/": {
                    "status": "failed",
                    "status_msg": "nonexistent alias",
                }
            }
        )
    )
    with pytest.raises(AdapterError, match="nonexistent alias"):
        fw.block("192.0.2.10")
    with pytest.raises(AdapterError, match="IP-Adresse"):
        fw.block("192.0.2.10; rm -rf /")
    with pytest.raises(AdapterError, match="Alias"):
        OPNsense(FakeClient(), alias="evil/../x")


def test_arp_table_as_device_source() -> None:
    rows = [
        {
            "mac": "00:00:5e:00:53:01",
            "ip": "192.0.2.10",
            "hostname": "tv",
            "manufacturer": "Beispiel",
            "expired": False,
            "permanent": False,
        },
        {"mac": "00:00:5e:00:53:02", "ip": "192.0.2.1", "permanent": True},  # Firewall selbst
        {"mac": "00:00:5e:00:53:03", "ip": "192.0.2.12", "expired": True},
        {"mac": "kaputt", "ip": "192.0.2.13"},
    ]
    [s] = OPNsense(FakeClient({"/api/diagnostics/interface/get_arp": rows})).fetch_sightings()
    assert (s.mac, s.ip, s.hostname, s.vendor, s.online, s.source) == (
        "00:00:5e:00:53:01", "192.0.2.10", "tv", "Beispiel", True, "opnsense",
    )  # fmt: skip


def test_client_requires_https_and_tls_check() -> None:
    with pytest.raises(AdapterError, match="https"):
        OPNsenseClient("http://192.0.2.1", "k", "s", cert_sha256="a" * 64)
    with pytest.raises(AdapterError, match="CERT_SHA256 oder"):
        OPNsenseClient("https://192.0.2.1", "k", "s")
    with pytest.raises(AdapterError, match="Fingerprint"):
        normalize_pin("zu-kurz")
    assert normalize_pin("AB:" * 31 + "AB") == "ab" * 32
    assert "s3cret" not in repr(
        OPNsenseClient("https://192.0.2.1", "key", "s3cret", cert_sha256="a" * 64)
    )


# --- TLS-Fingerprint gegen echten HTTPS-Server ------------------------------------


@pytest.fixture
def https_server(tmp_path: Path):
    cryptography = pytest.importorskip("cryptography")  # noqa: F841 – nur Testhilfe
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OPNsense.localdomain")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    cert_pem, key_pem = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    pin = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.headers.get("Authorization"))
            body = json.dumps({"rows": [{"ip": "192.0.2.50"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_pem, key_pem)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"https://127.0.0.1:{server.server_address[1]}", pin, seen
    server.shutdown()


def test_pinned_certificate_is_accepted(https_server: Any) -> None:
    url, pin, seen = https_server
    fw = OPNsense(OPNsenseClient(url, "key", "secret", cert_sha256=pin))
    assert fw.blocked() == {"192.0.2.50"}
    assert seen and seen[0] and seen[0].startswith("Basic ")


def test_wrong_pin_aborts_before_sending_credentials(https_server: Any) -> None:
    url, _, seen = https_server
    fw = OPNsense(OPNsenseClient(url, "key", "secret", cert_sha256="0" * 64))
    with pytest.raises(AdapterError, match="Fingerprint"):
        fw.blocked()
    assert seen == []  # Server hat keine Anfrage (und kein Passwort) bekommen


# --- Trennen / Freigeben ------------------------------------------------------------


class FakeBlocker:
    def __init__(self, fail: bool = False) -> None:
        self.ips: set[str] = set()
        self.fail = fail

    def block(self, ip: str) -> None:
        if self.fail:
            raise AdapterError("Firewall nicht erreichbar")
        self.ips.add(ip)

    def unblock(self, ip: str) -> None:
        self.ips.discard(ip)

    def blocked(self) -> set[str]:
        return set(self.ips)

    def listed(self) -> set[str]:
        return self.blocked()


def _incident_for(store: Store, mac: str = MAC_A, **device: Any) -> int:
    """Eingestuftes, gerade gesehenes Gerät mit Vorfall – nur ein solches ist trennbar."""
    Engine(store).process(
        sightings=[DeviceSighting(mac=mac, at=T0, ip=device.pop("ip", IP_A))], now=T0
    )
    d = store.device(mac)
    assert d is not None
    device = {"trust": TrustLevel.KNOWN, "last_seen": utcnow(), **device}
    store.save_device(Device(**{**{f: getattr(d, f) for f in d.__slots__}, **device}))
    return next(i.id for i in store.incidents() if i.device_mac == mac) or 0


def test_disconnect_and_release(store: Store) -> None:
    blocker = FakeBlocker()
    iid = _incident_for(store)
    updated = disconnect(store, blocker, iid, note="unbekannt")
    assert updated.status is IncidentStatus.DISCONNECTED and blocker.ips == {IP_A}
    assert store.block(MAC_A)["ip"] == IP_A  # type: ignore[index]
    assert store.block(MAC_A)["origin"] is BlockOrigin.ALUCO  # type: ignore[index]
    assert "über die Firewall getrennt" in store.events(limit=1)[0].title
    release(store, blocker, MAC_A)
    assert blocker.ips == set() and store.block(MAC_A) is None
    with pytest.raises(QuarantineError):
        release(store, blocker, MAC_A)


def test_disconnect_records_entry_that_was_already_in_the_alias(store: Store) -> None:
    """Stand die Adresse schon im Alias, hat Aluco sie nicht gesetzt."""
    blocker = FakeBlocker()
    blocker.ips.add(IP_A)
    disconnect(store, blocker, _incident_for(store))
    assert store.block(MAC_A)["origin"] is BlockOrigin.PREEXISTING  # type: ignore[index]


@pytest.mark.parametrize(
    ("extra", "error"),
    [({"protected": True}, "geschützt"), ({"trust": TrustLevel.COMPANY}, "geschützt")],
)
def test_protected_devices_are_never_blocked(
    store: Store, extra: dict[str, Any], error: str
) -> None:
    blocker = FakeBlocker()
    iid = _incident_for(store, **extra)
    with pytest.raises(TransitionError, match=error):
        disconnect(store, blocker, iid)
    assert blocker.ips == set()


def test_firewall_failure_leaves_the_incident_open(store: Store) -> None:
    iid = _incident_for(store)
    with pytest.raises(AdapterError):
        disconnect(store, FakeBlocker(fail=True), iid)
    assert store.incident_by_id(iid).status is IncidentStatus.NEW  # type: ignore[union-attr]
    # Der Eintrag könnte noch wirken: Der Vermerk bleibt unfertig, bis ein Lauf nachsieht.
    assert store.block(MAC_A)["state"] == "pending"  # type: ignore[index]


def test_no_ip_no_block(store: Store) -> None:
    iid = _incident_for(store, ip=None)
    with pytest.raises(QuarantineError, match="IP"):
        disconnect(store, FakeBlocker(), iid)


def test_resync_follows_dhcp_change(store: Store) -> None:
    blocker = FakeBlocker()
    disconnect(store, blocker, _incident_for(store))
    Engine(store).process(sightings=[DeviceSighting(mac=MAC_A, at=T0, ip="192.0.2.77")], now=T0)
    [change] = resync(store, blocker).moved
    assert change.endswith("192.0.2.10 → 192.0.2.77")
    assert resync(store, blocker).moved == []  # nichts mehr zu tun
    assert blocker.ips == {"192.0.2.77"} and store.block(MAC_A)["ip"] == "192.0.2.77"  # type: ignore[index]


# --- Konfiguration und Dashboard ------------------------------------------------------


def test_firewall_settings() -> None:
    assert firewall_settings_from_env({}).enabled is False
    base = {
        "OPNSENSE_URL": "https://192.0.2.1",
        "OPNSENSE_API_KEY": "k",
        "OPNSENSE_API_SECRET": "s",
    }
    with pytest.raises(ConfigError, match="CERT_SHA256 oder"):
        firewall_settings_from_env(base)
    with pytest.raises(ConfigError, match="https"):
        firewall_settings_from_env(
            base | {"OPNSENSE_URL": "http://192.0.2.1", "OPNSENSE_CERT_SHA256": "a" * 64}
        )
    fw = firewall_settings_from_env(
        base | {"OPNSENSE_API_SECRET": "geheim-123", "OPNSENSE_CERT_SHA256": "a" * 64}
    )
    assert fw.enabled and fw.alias == "aluco_quarantine"
    assert "geheim-123" not in repr(fw)


# --- Schreiben in die Firewall nur mit ausdrücklicher Freigabe ------------------------

FW_ENV = {
    "OPNSENSE_URL": "https://192.0.2.1",
    "OPNSENSE_API_KEY": "k",
    "OPNSENSE_API_SECRET": "s",
    "OPNSENSE_CERT_SHA256": "a" * 64,
}


def test_firewall_write_is_off_by_default() -> None:
    fw = firewall_settings_from_env(FW_ENV)
    assert fw.enabled and fw.write is False and fw.can_write is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("true", True), ("TRUE", True), ("1", True), ("yes", True), ("false", False), ("0", False)],
)
def test_firewall_write_values(raw: str, expected: bool) -> None:
    fw = firewall_settings_from_env(FW_ENV | {"ALUCO_FIREWALL_WRITE": raw})
    assert fw.write is expected and fw.can_write is expected


def test_firewall_write_typo_stops_start() -> None:
    # Ein Tippfehler darf nicht still wie „aus" (oder „an") wirken.
    with pytest.raises(ConfigError, match="ALUCO_FIREWALL_WRITE"):
        firewall_settings_from_env(FW_ENV | {"ALUCO_FIREWALL_WRITE": "ture"})


def test_firewall_write_needs_a_firewall() -> None:
    fw = firewall_settings_from_env({"ALUCO_FIREWALL_WRITE": "true"})
    assert fw.enabled is False and fw.can_write is False


def test_runner_without_write_reads_arp_but_never_gets_a_blocker(tmp_path: Path) -> None:
    from aluco.config import Config
    from aluco.runner import build_runner

    store = Store(tmp_path / "a.db")
    runner = build_runner(Config(firewall=firewall_settings_from_env(FW_ENV)), store)
    assert runner._blocker is None  # kein resync, kein block/unblock
    assert any(isinstance(s, OPNsense) for s in runner._device_sources)  # ARP bleibt

    cfg = Config(firewall=firewall_settings_from_env(FW_ENV | {"ALUCO_FIREWALL_WRITE": "true"}))
    assert isinstance(build_runner(cfg, store)._blocker, OPNsense)
    store.close()


def _web_with_firewall(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, write: str
) -> tuple[TestClient, int, FakeBlocker]:
    """Dashboard mit konfigurierter Firewall; der echte Adapter wird durch eine Attrappe ersetzt."""
    import aluco.runner

    fake = FakeBlocker()
    monkeypatch.setattr(aluco.runner, "build_firewall", lambda fw: fake)
    path = tmp_path / "a.db"
    s = Store(path)
    iid = _incident_for(s)
    s.close()
    fw = firewall_settings_from_env(FW_ENV | {"ALUCO_FIREWALL_WRITE": write})
    client = TestClient(
        create_app(WebConfig(db_path=path, password="x" * 12, firewall=fw)),
        follow_redirects=False,
    )
    client.post("/login", data={"password": "x" * 12}, headers={"Origin": "http://testserver"})
    return client, iid, fake


def test_dashboard_without_write_never_touches_the_firewall(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, iid, fake = _web_with_firewall(tmp_path, monkeypatch, "false")
    assert "hx-confirm" not in client.get("/incidents").text  # kein aktiver Trennen-Knopf
    r = client.post(
        f"/incidents/{iid}/status", data={"status": "disconnected", "confirm": "ja"}, headers=H
    )
    assert r.status_code == 400 and fake.ips == set()

    fake.ips.add(IP_A)  # Eintrag, den jemand anderes gesetzt hat
    r = client.post(f"/devices/{MAC_A}/release", headers=H)
    assert r.status_code == 400 and fake.ips == {IP_A}


class RecordingBlocker(FakeBlocker):
    """Merkt sich jeden Aufruf – auch lesende."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[str] = []

    def block(self, ip: str) -> None:
        self.calls.append(f"block {ip}")
        super().block(ip)

    def unblock(self, ip: str) -> None:
        self.calls.append(f"unblock {ip}")
        super().unblock(ip)

    def blocked(self) -> set[str]:
        self.calls.append("blocked")
        return super().blocked()


def _offline(env: dict[str, str]) -> Any:
    """Runner-Konfiguration ohne Feeds und KI – der Test lädt nichts aus dem Netz."""
    from aluco.config import Config

    return Config(firewall=firewall_settings_from_env(env), threat_feeds="off", nrd_feeds="off")


def test_runner_without_write_never_calls_the_firewall_and_warns_about_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import aluco.runner
    from aluco.runner import build_runner

    store = Store(tmp_path / "a.db")
    disconnect(store, FakeBlocker(), _incident_for(store))  # Sperre aus der Zeit vor dem Update
    fake = RecordingBlocker()
    fake.ips.add(IP_A)
    monkeypatch.setattr(aluco.runner, "build_firewall", lambda fw: fake)
    env = FW_ENV | {"OPNSENSE_ARP": "false"}
    with caplog.at_level("WARNING", logger="aluco.runner"):
        runner = build_runner(_offline(env), store)
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "1 Sperre(n)" in errors[0]
    assert "ALUCO_FIREWALL_WRITE=true setzen" in errors[0]
    assert any(
        r.levelno == logging.WARNING and "nur lesen" in r.getMessage() for r in caplog.records
    )

    runner.run_once(now=T0)
    assert fake.calls == [] and fake.ips == {IP_A}  # weder gelesen noch geschrieben

    fake.calls.clear()
    caplog.clear()
    env |= {"ALUCO_FIREWALL_WRITE": "true"}
    build_runner(_offline(env), store).run_once(now=T0)
    assert "blocked" in fake.calls  # mit Freigabe läuft der Abgleich
    assert "Sperre(n)" not in caplog.text and "nur lesen" not in caplog.text
    store.close()


def test_blocks_without_any_firewall_name_both_settings(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from aluco.runner import build_runner

    store = Store(tmp_path / "a.db")
    disconnect(store, FakeBlocker(), _incident_for(store))  # Firewall später aus der .env entfernt
    with caplog.at_level("WARNING", logger="aluco.runner"):
        build_runner(_offline({}), store)
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "OPNSENSE_* und ALUCO_FIREWALL_WRITE=true" in errors[0]
    store.close()


def test_dashboard_read_only_says_why(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, iid, fake = _web_with_firewall(tmp_path, monkeypatch, "false")
    assert "ALUCO_FIREWALL_WRITE" in client.get("/incidents").text
    assert "Braucht die Firewall" not in client.get("/incidents").text
    r = client.post(
        f"/incidents/{iid}/status", data={"status": "disconnected", "confirm": "ja"}, headers=H
    )
    assert "ALUCO_FIREWALL_WRITE" in r.text

    s = Store(tmp_path / "a.db")
    s.save_block(MAC_A, IP_A, T0, iid, BlockOrigin.ALUCO)
    s.close()
    page = client.get(f"/devices/{MAC_A}").text
    assert "ALUCO_FIREWALL_WRITE=true" in page and "/release" not in page
    r = client.post(f"/devices/{MAC_A}/release", headers=H)
    assert r.status_code == 400 and "ALUCO_FIREWALL_WRITE" in r.text
    assert fake.ips == set()  # die Firewall wurde nie berührt


def test_dashboard_with_write_disconnects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, iid, fake = _web_with_firewall(tmp_path, monkeypatch, "true")
    r = client.post(
        f"/incidents/{iid}/status", data={"status": "disconnected", "confirm": "ja"}, headers=H
    )
    assert r.status_code == 200 and fake.ips == {IP_A}


def _web(tmp_path: Path, blocker: Any, **device: Any) -> tuple[TestClient, int]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "a.db"
    s = Store(path)
    iid = _incident_for(s, **device)
    s.close()
    client = TestClient(
        create_app(WebConfig(db_path=path, password="x" * 12), blocker=blocker),
        follow_redirects=False,
    )
    client.post("/login", data={"password": "x" * 12}, headers={"Origin": "http://testserver"})
    return client, iid


H = {"Origin": "http://testserver", "HX-Request": "true"}


def test_dashboard_disconnect_requires_firewall_and_confirmation(tmp_path: Path) -> None:
    client, iid = _web(tmp_path, None)
    assert "Braucht die Firewall" in client.get("/incidents").text
    assert (
        client.post(
            f"/incidents/{iid}/status", data={"status": "disconnected", "confirm": "ja"}, headers=H
        ).status_code
        == 400
    )

    blocker = FakeBlocker()
    client, iid = _web(tmp_path / "2", blocker)
    assert "hx-confirm" in client.get("/incidents").text
    r = client.post(f"/incidents/{iid}/status", data={"status": "disconnected"}, headers=H)
    assert r.status_code == 400 and blocker.ips == set()  # ohne Bestätigung nichts
    r = client.post(
        f"/incidents/{iid}/status", data={"status": "disconnected", "confirm": "ja"}, headers=H
    )
    assert r.status_code == 200 and "getrennt" in r.text and blocker.ips == {IP_A}

    page = client.get(f"/devices/{MAC_A}").text
    assert "Getrennt seit" in page and "Freigeben" in page and "style=" not in page
    assert "Getrennt – neue IPv4-Verbindungen gesperrt" in client.get("/devices").text
    r = client.post(f"/devices/{MAC_A}/release", headers={"Origin": "http://testserver"})
    assert r.status_code == 303 and blocker.ips == set()


def test_dashboard_refuses_to_disconnect_unclassified_device(tmp_path: Path) -> None:
    blocker = FakeBlocker()
    client, iid = _web(tmp_path, blocker, trust=TrustLevel.UNKNOWN)
    page = client.get("/incidents").text
    assert "Noch nicht eingestuft" in page and "hx-confirm" not in page
    r = client.post(
        f"/incidents/{iid}/status", data={"status": "disconnected", "confirm": "ja"}, headers=H
    )
    assert r.status_code == 409 and "noch nicht eingestuft" in r.text
    assert blocker.ips == set()


def test_dashboard_reports_firewall_errors(tmp_path: Path) -> None:
    client, iid = _web(tmp_path, FakeBlocker(fail=True))
    r = client.post(
        f"/incidents/{iid}/status", data={"status": "disconnected", "confirm": "ja"}, headers=H
    )
    assert r.status_code == 502 and "nicht erreichbar" in r.text


def test_unknown_mac_device_b_unaffected(store: Store) -> None:
    blocker = FakeBlocker()
    disconnect(store, blocker, _incident_for(store))
    _incident_for(store, mac=MAC_B, ip="192.0.2.20")
    assert blocker.ips == {IP_A}


# --- #114: Abgleich mit der Firewall, Schutzstatus --------------------------------------


def _new_ip(store: Store, ip: str = "192.0.2.77") -> None:
    Engine(store).process(sightings=[DeviceSighting(mac=MAC_A, at=T0, ip=ip)], now=T0)


def _events(store: Store, tag: str) -> int:
    return sum(1 for e in store.events(limit=50) if e.tag == tag)


def test_removed_alias_entry_is_reported_once_and_not_restored(store: Store) -> None:
    blocker = FakeBlocker()
    disconnect(store, blocker, _incident_for(store))
    blocker.ips.clear()  # von Hand in OPNsense entfernt

    first = resync(store, blocker)
    assert len(first.warnings) == 1 and "Sperre fehlt" in first.warnings[0]
    assert resync(store, blocker).warnings == []  # nur einmal
    assert _events(store, "block_missing") == 1

    _new_ip(store)  # späterer IP-Wechsel stellt die Sperre nicht indirekt wieder her
    assert resync(store, blocker).moved == []
    assert blocker.ips == set()

    blocker.ips.add(IP_A)  # wieder eingetragen → Abweichung vorbei
    resync(store, blocker)
    blocker.ips.clear()
    assert len(resync(store, blocker).warnings) == 1  # neue Abweichung → neue Meldung


def test_protect_or_company_refused_while_disconnected(store: Store) -> None:
    from aluco.devices import DeviceBlockedError, set_protected, set_trust, update_device

    disconnect(store, FakeBlocker(), _incident_for(store))
    with pytest.raises(DeviceBlockedError, match="erst freigeben"):
        set_protected(store, MAC_A, True)
    with pytest.raises(DeviceBlockedError):
        set_trust(store, MAC_A, TrustLevel.COMPANY)
    with pytest.raises(DeviceBlockedError):
        update_device(store, MAC_A, name="Neu", protected=True, notes="x", trust=TrustLevel.UNKNOWN)
    d = store.device(MAC_A)
    assert (
        d is not None and d.name != "Neu" and d.notes == "" and not d.protected
    )  # nichts gespeichert


def test_legacy_protected_and_blocked_is_reported_and_not_moved(store: Store) -> None:
    blocker = FakeBlocker()
    disconnect(store, blocker, _incident_for(store))
    d = store.device(MAC_A)
    assert d is not None
    store.save_device(Device(**{**{f: getattr(d, f) for f in d.__slots__}, "protected": True}))
    _new_ip(store)
    result = resync(store, blocker)
    assert result.moved == [] and len(result.warnings) == 1
    assert blocker.ips == {IP_A}  # alte Sperre bleibt, keine neue
    assert _events(store, "block_protected") == 1
    # Altfall bleibt bearbeitbar (kein Wechsel → keine Ablehnung)
    from aluco.devices import update_device

    update_device(store, MAC_A, name="Alt", protected=True, notes="", trust=d.trust)


def test_dashboard_refuses_protect_while_disconnected_without_partial_save(
    tmp_path: Path,
) -> None:
    path = tmp_path / "q.db"
    s = Store(path)
    disconnect(s, FakeBlocker(), _incident_for(s))
    s.close()
    client = TestClient(create_app(WebConfig(db_path=path, password="x" * 12)))
    origin = {"Origin": "http://testserver"}
    client.post("/login", data={"password": "x" * 12}, headers=origin)
    r = client.post(
        f"/devices/{MAC_A}",
        data={"name": "Neu", "protected": "on", "notes": "n", "trust": "unknown"},
        headers=origin,
    )
    assert r.status_code == 409 and "erst freigeben" in r.text
    s = Store(path)
    d = s.device(MAC_A)
    assert d is not None and d.name != "Neu" and not d.protected
    s.close()


def test_cli_refuses_protect_while_disconnected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from aluco.__main__ import main

    path = tmp_path / "c.db"
    s = Store(path)
    disconnect(s, FakeBlocker(), _incident_for(s))
    s.close()
    monkeypatch.setenv("ALUCO_DB_PATH", str(path))
    assert main(["device", "protect", MAC_A]) == 1
    assert "erst freigeben" in capsys.readouterr().err
    assert main(["device", "set-trust", MAC_A, "company"]) == 1


# --- Abgleich gegen den heutigen Inhaber der Adresse (Schema v13) ------------------------


def _taken_over(store: Store, blocker: FakeBlocker, **holder: Any) -> None:
    """MAC_A ist getrennt, MAC_B übernimmt dessen Adresse."""
    disconnect(store, blocker, _incident_for(store))
    Engine(store).process(sightings=[DeviceSighting(mac=MAC_B, at=T0, ip=IP_A)], now=T0)
    d = store.device(MAC_B)
    assert d is not None
    store.save_device(Device(**{**{f: getattr(d, f) for f in d.__slots__}, **holder}))


def test_own_block_is_lifted_when_address_is_reassigned(store: Store) -> None:
    blocker = FakeBlocker()
    _taken_over(store, blocker)
    result = resync(store, blocker)
    assert result.released and not result.urgent and blocker.ips == set()
    assert store.block(MAC_A) is None and _events(store, "block_released") == 1
    assert resync(store, blocker).released == []


def test_legacy_block_on_reassigned_address_is_a_conflict(store: Store) -> None:
    blocker = FakeBlocker()
    _taken_over(store, blocker, trust=TrustLevel.COMPANY)
    store._db.execute("UPDATE blocks SET origin = 'legacy'")
    result = resync(store, blocker)
    assert result.urgent and len(result.warnings) == 1 and blocker.ips == {IP_A}
    assert store.block(MAC_A)["state"] is BlockState.CONFLICT  # type: ignore[index]
    assert resync(store, blocker).warnings == []  # nur einmal gemeldet
    release(store, blocker, MAC_A)  # Auflösung von Hand
    assert blocker.ips == set() and store.block(MAC_A) is None


def test_failed_release_is_finished_when_entry_disappears(store: Store) -> None:
    class Stuck(FakeBlocker):
        def unblock(self, ip: str) -> None:
            raise AdapterError("Firewall nicht erreichbar")

    blocker = Stuck()
    _taken_over(store, blocker)
    result = resync(store, blocker)
    assert result.warnings and result.released == []
    assert store.block(MAC_A)["state"] is BlockState.RELEASE_FAILED  # type: ignore[index]
    blocker.ips.clear()  # z. B. von Hand in OPNsense entfernt
    assert resync(store, blocker).released and store.block(MAC_A) is None


def test_block_does_not_follow_to_unconfirmed_address(store: Store) -> None:
    blocker = FakeBlocker()
    disconnect(store, blocker, _incident_for(store))
    d = store.device(MAC_A)
    assert d is not None
    store.save_device(Device(**{**{f: getattr(d, f) for f in d.__slots__}, "online": False}))
    store._db.execute("UPDATE devices SET ip = '192.0.2.77'")
    result = resync(store, blocker)
    assert result.moved == [] and len(result.warnings) == 1 and blocker.ips == {IP_A}
    assert _events(store, "block_conflict") == 1
