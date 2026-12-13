"""Laptop-Agent (#75): ausgehende Verbindungen, Datenmenge pro Programm, Upload-Vorfall."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from aluco.agent import (
    MB,
    AgentError,
    connections,
    process_report,
    traffic_delta,
    validate_report,
)
from aluco.agent import traffic as traffic_rows
from aluco.config import AgentSettings, ConfigError, agent_settings_from_env
from aluco.devices import set_trust
from aluco.model import IncidentStatus, TrustLevel
from aluco.store import Store
from aluco.web import WebConfig, create_app
from aluco.web.views import fmt_bytes
from tests.conftest import MAC_A, T0
from tests.test_agent import laptop, report  # noqa: F401 – Fixture

ON = AgentSettings(learn_hours=0, traffic=True, upload_mb=100)
STEP = timedelta(minutes=10)
CONN = [{"name": "curl", "protocol": "6", "remote_address": "198.51.100.7", "remote_port": "443"}]


def nettop(*rows: tuple[str, int, int, int]) -> list[dict[str, str]]:
    return [
        {"name": n, "pid": str(pid), "bytes_in": str(i), "bytes_out": str(o)}
        for n, pid, i, o in rows
    ]


def conn(name: str, remote: str, port: str, protocol: str = "6") -> dict[str, str]:
    return {"name": name, "protocol": protocol, "remote_address": remote, "remote_port": port}


def run(store: Store, at: Any, settings: AgentSettings = ON, **changes: Any) -> Any:
    return process_report(store, MAC_A, report(**changes), now=at, settings=settings)


def upload_incidents(store: Store) -> list[Any]:
    return [i for i in store.incidents() if i.rule == "agent_upload"]


# --- Einstellungen ------------------------------------------------------------------


def test_settings_from_env() -> None:
    s = agent_settings_from_env({})
    assert not s.traffic and s.upload_mb == 500 and s.upload_allow == frozenset()
    s = agent_settings_from_env(
        {
            "ALUCO_AGENT_TRAFFIC": "true",
            "ALUCO_AGENT_UPLOAD_MB": "50",
            "ALUCO_AGENT_UPLOAD_ALLOW": " Dropbox , zoom.us ,",
        }
    )
    assert s.traffic and s.upload_mb == 50 and s.upload_allow == {"dropbox", "zoom.us"}
    for bad in ("x", "0"):
        with pytest.raises(ConfigError):
            agent_settings_from_env({"ALUCO_AGENT_UPLOAD_MB": bad})


# --- Bericht lesen ------------------------------------------------------------------


def test_validate_allows_more_rows_for_connections_only() -> None:
    validate_report({"connections": [{"name": "x"}] * 2000})
    with pytest.raises(AgentError):
        validate_report({"connections": [{"name": "x"}] * 2001})
    with pytest.raises(AgentError):
        validate_report({"autostart": [{"label": "x"}] * 501})


def test_connections_skip_local_and_normalize() -> None:
    rows = [
        conn("firefox", "198.51.100.7", "443"),
        conn("firefox", "198.51.100.7", "443"),
        conn("", "2001:DB8::1", "53", "17"),
        conn("rapportd", "fe80:e::1", "1"),
        conn("x", "127.0.0.1", "80"),
        conn("x", "224.0.0.251", "5353", "17"),
        conn("x", "kaputt", "80"),
        conn("x", "198.51.100.8", "0"),
    ]
    clean = validate_report({"connections": rows})
    assert connections(clean) == {
        ("firefox", "198.51.100.7", 443, "tcp"),
        ("unbekannt", "2001:db8::1", 53, "udp"),
    }


def test_traffic_rows_and_delta() -> None:
    clean = validate_report(
        {"traffic": [*nettop(("Mail", 10, 100, 50), ("Mail", 11, 5, 5)), {"name": "x", "pid": "a"}]}
    )
    current = traffic_rows(clean)
    assert current == {"Mail.10": ("Mail", 100, 50), "Mail.11": ("Mail", 5, 5)}
    # bekannter Prozess → Differenz; neuer → alles; kleinerer Zähler (PID neu vergeben) → alles
    previous = {"Mail.10": [40, 50], "Mail.11": [9, 9]}
    assert traffic_delta(current, previous) == {"Mail": (60 + 5, 0 + 5)}
    assert traffic_delta(current, {}) == {"Mail": (105, 55)}
    assert traffic_delta({"a.1": ("a", 5, 5)}, {"a.1": [5, 5]}) == {}


# --- Auswertung ---------------------------------------------------------------------


def test_off_by_default_stores_nothing(laptop: Store) -> None:  # noqa: F811
    for n in range(3):
        process_report(
            laptop,
            MAC_A,
            report(connections=CONN, traffic=nettop(("curl", 5, 10, 10 + n * 999 * MB))),
            now=T0 + n * STEP,
            settings=AgentSettings(learn_hours=0),
        )
    assert laptop.connections(MAC_A, since=T0) == []
    assert laptop.top_traffic(MAC_A, since=T0) == []
    assert laptop.agent_counters(MAC_A) == {}


def test_connections_are_aggregated(laptop: Store) -> None:  # noqa: F811
    run(laptop, T0, connections=CONN)
    run(laptop, T0 + STEP, connections=CONN)
    (c,) = laptop.connections(MAC_A, since=T0)
    assert (c["program"], c["remote"], c["port"], c["protocol"], c["seen"]) == (
        "curl", "198.51.100.7", 443, "tcp", 2,
    )  # fmt: skip
    assert c["first_seen"] == T0 and c["last_seen"] == T0 + STEP


def test_first_counters_are_baseline_then_deltas_per_hour(laptop: Store) -> None:  # noqa: F811
    run(laptop, T0, traffic=nettop(("Mail", 10, 1000, 2000)))
    assert laptop.top_traffic(MAC_A, since=T0) == []  # nur Ausgangspunkt
    run(laptop, T0 + STEP, traffic=nettop(("Mail", 10, 1500, 2100), ("curl", 99, 7, 3)))
    run(laptop, T0 + 2 * STEP, traffic=nettop(("Mail", 10, 1600, 2100)))
    assert laptop.top_traffic(MAC_A, since=T0) == [("Mail", 600, 100), ("curl", 7, 3)]
    assert upload_incidents(laptop) == []


def test_gap_between_reports_only_resets_baseline(laptop: Store) -> None:  # noqa: F811
    """Laptop unterwegs ohne Verbindung zu Aluco: die Menge vieler Stunden ist kein Upload einer
    Stunde."""
    run(laptop, T0, traffic=nettop(("Mail", 10, 0, 1)))
    run(laptop, T0 + timedelta(hours=8), traffic=nettop(("Mail", 10, 0, 5000 * MB)))
    assert laptop.top_traffic(MAC_A, since=T0) == []
    assert upload_incidents(laptop) == []
    run(laptop, T0 + timedelta(hours=8) + STEP, traffic=nettop(("Mail", 10, 0, 5001 * MB)))
    assert laptop.top_traffic(MAC_A, since=T0) == [("Mail", 0, MB)]


def test_report_without_counters_keeps_baseline(laptop: Store) -> None:  # noqa: F811
    run(laptop, T0, traffic=nettop(("Mail", 10, 0, 100)))
    run(laptop, T0 + STEP, traffic=[])
    assert laptop.agent_counters(MAC_A)["procs"] == {"Mail.10": [0, 100]}


def test_upload_over_limit_opens_one_incident_per_crossing(laptop: Store) -> None:  # noqa: F811
    run(laptop, T0, traffic=nettop(("syshelperd", 7, 0, 0), ("Mail", 1, 0, 0)))
    r = run(laptop, T0 + STEP, traffic=nettop(("syshelperd", 7, 0, 60 * MB), ("Mail", 1, 0, MB)))
    assert r.incidents == 0
    r = run(laptop, T0 + 2 * STEP, traffic=nettop(("syshelperd", 7, 0, 120 * MB)))
    assert r.incidents == 1 and r.new_items == ["Viel Upload: syshelperd"]
    (inc,) = upload_incidents(laptop)
    assert inc.title == "Laptop: syshelperd hat 120 MB in einer Stunde hochgeladen"
    assert inc.details["upload_mb"] == "120" and inc.details["limit_mb"] == "100"
    # weiter über der Grenze in derselben Stunde → kein weiterer Vorfall, keine Wiederholung
    run(laptop, T0 + 3 * STEP, traffic=nettop(("syshelperd", 7, 0, 400 * MB)))
    (inc,) = upload_incidents(laptop)
    assert inc.occurrences == 1


def test_ignored_upload_incident_stays_ignored(laptop: Store) -> None:  # noqa: F811
    run(laptop, T0, traffic=nettop(("zoom.us", 7, 0, 0)))
    run(laptop, T0 + STEP, traffic=nettop(("zoom.us", 7, 0, 200 * MB)))
    (inc,) = upload_incidents(laptop)
    from aluco.incidents import IncidentService

    IncidentService(laptop).transition(inc.id or 0, IncidentStatus.IGNORED, at=T0 + STEP)
    later = T0 + timedelta(hours=1)
    run(laptop, later, traffic=nettop(("zoom.us", 7, 0, 200 * MB)))
    run(laptop, later + STEP, traffic=nettop(("zoom.us", 7, 0, 400 * MB)))
    (inc,) = upload_incidents(laptop)
    assert inc.status is IncidentStatus.IGNORED and inc.occurrences == 2


def test_upload_allow_list_and_learning_phase(laptop: Store) -> None:  # noqa: F811
    allow = AgentSettings(
        learn_hours=0, traffic=True, upload_mb=100, upload_allow=frozenset({"Dropbox"})
    )
    run(laptop, T0, allow, traffic=nettop(("Dropbox", 1, 0, 0)))
    run(laptop, T0 + STEP, allow, traffic=nettop(("Dropbox", 1, 0, 900 * MB)))
    assert upload_incidents(laptop) == []

    learning = AgentSettings(learn_hours=24, traffic=True, upload_mb=100)
    later = T0 + timedelta(hours=1)
    run(laptop, later, learning, traffic=nettop(("curl", 2, 0, 0)))
    run(laptop, later + STEP, learning, traffic=nettop(("curl", 2, 0, 900 * MB)))
    assert upload_incidents(laptop) == []  # Lernphase ab dem ersten Zählerstand (T0)
    later = T0 + timedelta(hours=25)
    run(laptop, later, learning, traffic=nettop(("curl", 3, 0, 0)))
    run(laptop, later + STEP, learning, traffic=nettop(("curl", 3, 0, 900 * MB)))
    assert len(upload_incidents(laptop)) == 1


# --- Speicher -----------------------------------------------------------------------


def test_purge_and_company_device_delete_traffic(laptop: Store) -> None:  # noqa: F811
    run(laptop, T0, connections=CONN, traffic=nettop(("curl", 1, 0, 0)))
    run(laptop, T0 + STEP, traffic=nettop(("curl", 1, 5, 5)))
    assert laptop.purge_agent_traffic(older_than=T0 + timedelta(days=1)) == 2
    run(laptop, T0 + timedelta(days=2), connections=CONN)
    set_trust(laptop, MAC_A, TrustLevel.COMPANY)
    assert laptop.connections(MAC_A, since=T0) == []


def test_migration_v9_adds_counters(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    s = Store(path)
    s._db.execute("ALTER TABLE agents DROP COLUMN version")  # v11
    s._db.execute("DROP INDEX incidents_notify_pending")  # v10
    s._db.execute("ALTER TABLE incidents DROP COLUMN notified_at")
    s._db.execute("ALTER TABLE incidents DROP COLUMN notify")
    s._db.execute("ALTER TABLE agents DROP COLUMN counters")
    s._db.execute("DROP TABLE agent_connections")
    s._db.execute("DROP TABLE agent_traffic")
    s._db.execute("PRAGMA user_version = 8")
    s.close()
    s = Store(path)
    assert s.top_traffic(MAC_A, since=T0) == []
    s.close()


# --- Oberfläche ---------------------------------------------------------------------


def test_fmt_bytes() -> None:
    assert fmt_bytes(950) == "950 B"
    assert fmt_bytes(1536) == "1,5 KB"
    assert fmt_bytes(300 * MB) == "300 MB"
    assert fmt_bytes(5 * 1024 * MB) == "5,0 GB"


def test_device_page_shows_traffic(tmp_path: Path) -> None:
    from aluco.agent import hash_token
    from aluco.model import Device, utcnow

    db = tmp_path / "a.db"
    s = Store(db)
    now = utcnow()
    s.save_device(Device(mac=MAC_A, first_seen=now, last_seen=now, name="Laptop"))
    s.add_agent(MAC_A, hash_token("x" * 30), now)
    s.record_connection(MAC_A, "curl", "198.51.100.7", 443, "tcp", now)
    s.add_traffic(MAC_A, now, "curl", 2048, 3 * MB)
    s.close()
    cfg = WebConfig(db_path=db, password="pw", agent=AgentSettings(traffic=True))
    with TestClient(create_app(cfg)) as client:
        client.post("/login", data={"password": "pw"}, headers={"origin": "http://testserver"})
        html = client.get(f"/devices/{MAC_A}").text
    assert "Datenverkehr" in html and "198.51.100.7:443/tcp" in html
    assert "3,0 MB" in html and "2,0 KB" in html
