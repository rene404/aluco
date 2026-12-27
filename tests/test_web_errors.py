"""Fehlertexte im Dashboard: htmx tauscht bei 4xx und 5xx ohne Einstellung nichts aus.

Die Anzeige selbst übernimmt htmx im Browser. Hier steht fest, was der Server dafür liefert:
die Einstellung, den Platz auf jeder Seite und einen Text, der als HTML ungefährlich ist.
"""

from __future__ import annotations

import html
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from aluco.adapters.base import AdapterError
from aluco.devices import set_trust
from aluco.engine import Engine
from aluco.model import DeviceSighting, TrustLevel, utcnow
from aluco.quarantine import disconnect
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B

ORIGIN = {"Origin": "http://testserver"}
HX = {"HX-Request": "true"} | ORIGIN
EVIL = "<img src=x onerror=alert(1)>"


class Firewall:
    broken = False

    def __init__(self) -> None:
        self.ips: set[str] = set()

    def _call(self) -> None:
        if self.broken:
            raise AdapterError(f"OPNsense {EVIL} nicht erreichbar")

    def listed(self) -> set[str]:
        self._call()
        return set(self.ips)

    blocked = listed

    def block(self, ip: str) -> None:
        self._call()
        self.ips.add(ip)

    def unblock(self, ip: str) -> None:
        self._call()
        self.ips.discard(ip)


@pytest.fixture
def firewall() -> Firewall:
    return Firewall()


@pytest.fixture
def client(tmp_path: Path, firewall: Firewall) -> TestClient:
    """Zwei eingestufte Geräte mit offenem Vorfall, das zweite ist getrennt."""
    path = tmp_path / "aluco.db"
    s = Store(path)
    now = utcnow()
    Engine(s).process([DeviceSighting(mac="00:00:5e:00:53:09", at=now)], now=now, learn_only=True)
    Engine(s).process(
        [
            DeviceSighting(mac=MAC_A, at=now, ip=IP_A, online=True),
            DeviceSighting(mac=MAC_B, at=now, ip=IP_B, online=True),
        ],
        now=now,
    )
    for mac in (MAC_A, MAC_B):
        set_trust(s, mac, TrustLevel.IOT)
    disconnect(s, firewall, _incident(s, MAC_B))
    s.close()
    app = create_app(WebConfig(db_path=path, password="x" * 12), blocker=firewall)
    client = TestClient(app, follow_redirects=False)
    assert client.post("/login", data={"password": "x" * 12}, headers=ORIGIN).status_code == 303
    client.incident = _incident_of(path, MAC_A)  # type: ignore[attr-defined]
    client.db = path  # type: ignore[attr-defined]
    return client


def _incident(s: Store, mac: str) -> int:
    return next(i.id for i in s.incidents() if i.device_mac == mac and i.id is not None)


def _incident_of(path: Path, mac: str) -> int:
    s = Store(path)
    try:
        return _incident(s, mac)
    finally:
        s.close()


def _disconnect(client: TestClient, headers: dict[str, str]):  # type: ignore[no-untyped-def]
    url = f"/incidents/{client.incident}/status"  # type: ignore[attr-defined]
    return client.post(url, data={"status": "disconnected", "confirm": "ja"}, headers=headers)


def _rule(page: str, status: int) -> dict[str, object]:
    """Die Regel, die htmx für diesen Status nimmt: die erste, deren Muster passt."""
    raw = re.search(r'name="htmx-config" content=\'([^\']+)\'', page)
    assert raw is not None
    rules = json.loads(html.unescape(raw[1]))["responseHandling"]
    return next(r for r in rules if re.search(r["code"], str(status)))


@pytest.mark.parametrize("path", ["/", "/incidents", "/devices", f"/devices/{MAC_A}", "/rules"])
def test_every_page_has_a_place_for_errors(client: TestClient, path: str) -> None:
    page = client.get(path).text
    assert len(re.findall(r'<div id="notice"[^>]*role="alert"[^>]*></div>', page)) == 1
    for status in (400, 403, 404, 409, 500, 502, 503):
        rule = _rule(page, status)
        assert rule["swap"] is True and rule["error"] is True
        assert rule["target"] == "#notice" and rule["swapOverride"] == "innerHTML"
        assert rule["select"] == "unset"  # sonst filtert hx-select den Text weg
    assert _rule(page, 200) == {"code": "[23]..", "swap": True}
    assert _rule(page, 204)["swap"] is False


def test_error_text_is_harmless_as_html(client: TestClient, firewall: Firewall) -> None:
    firewall.broken = True
    r = _disconnect(client, HX)
    assert r.status_code == 502 and r.headers["content-type"].startswith("text/html")
    assert EVIL not in r.text and html.escape(EVIL) in r.text
    assert int(r.headers["content-length"]) == len(r.content)
    assert "default-src 'self'" in r.headers["content-security-policy"]


def test_device_name_in_a_refusal_is_harmless(client: TestClient) -> None:
    """Auch eine Ablehnung (4xx) nennt fremde Namen, hier den eines geschützten Geräts."""
    s = Store(client.db)  # type: ignore[attr-defined]
    device = s.device(MAC_A)
    assert device is not None
    with s.transaction():
        s.save_device(replace(device, name=EVIL, protected=True))
    s.close()
    r = _disconnect(client, HX)
    assert r.status_code == 409
    assert EVIL not in r.text and html.escape(EVIL) in r.text


def test_search_and_filters_clear_the_error(client: TestClient) -> None:
    for path in ("/", "/devices"):
        page = client.get(path).text
        tags = re.findall(r"<[^>]*hx-get=[^>]*>", page)
        assert tags and all('hx-select-oob="#notice"' in tag for tag in tags)


def test_old_success_does_not_contradict_a_block(client: TestClient) -> None:
    page = f"/devices/{MAC_B}?released=1"
    assert "Gerät wieder freigegeben" not in client.get(page).text
    client.post(f"/devices/{MAC_B}/release", headers=HX)
    assert "Gerät wieder freigegeben" in client.get(page).text


def test_error_text_stays_plain_without_htmx(client: TestClient, firewall: Firewall) -> None:
    firewall.broken = True
    r = _disconnect(client, ORIGIN)
    assert r.status_code == 502 and r.headers["content-type"].startswith("text/plain")
    assert EVIL in r.text


def test_next_success_clears_the_error(client: TestClient) -> None:
    url = f"/incidents/{client.incident}/status"  # type: ignore[attr-defined]
    page = client.get("/incidents", headers=HX).text
    assert url in page and "hx-swap-oob" not in page  # nur in der Antwort auf eine Aktion
    r = client.post(url, data={"status": "resolved"}, headers=HX)
    assert r.status_code == 200
    assert '<div id="notice" hx-swap-oob="innerHTML"></div>' in r.text


def test_failed_release_never_looks_successful(client: TestClient, firewall: Firewall) -> None:
    """Die Adresse mit ``released=1`` kommt nur vom Server, erst nach dem Freigeben."""
    url = f"/devices/{MAC_B}/release"
    assert "released=1" not in client.get(f"/devices/{MAC_B}").text
    firewall.broken = True
    r = client.post(url, headers=HX)
    assert r.status_code == 502 and "HX-Redirect" not in r.headers
    firewall.broken = False
    r = client.post(url, headers=HX)
    assert r.status_code == 204 and r.headers["HX-Redirect"] == f"/devices/{MAC_B}?released=1"
    assert firewall.ips == set()


def test_release_without_htmx_still_redirects(client: TestClient) -> None:
    r = client.post(f"/devices/{MAC_B}/release", headers=ORIGIN)
    assert r.status_code == 303 and r.headers["location"] == f"/devices/{MAC_B}?released=1"
