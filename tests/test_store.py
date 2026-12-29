from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from aluco.engine import Engine
from aluco.model import (
    BlockOrigin,
    BlockState,
    Device,
    DeviceSighting,
    Incident,
    IncidentStatus,
    NotifyState,
    Severity,
    TrustLevel,
)
from aluco.store import Store
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0, UNDO_V13, UNDO_V14, undo_since_v10


def test_device_roundtrip_and_update(store: Store) -> None:
    d = Device(mac=MAC_A, first_seen=T0, last_seen=T0, ip=IP_A, trust=TrustLevel.IOT)
    store.save_device(d)
    assert store.device(MAC_A) == d

    moved = Device(mac=MAC_A, first_seen=T0, last_seen=T0 + timedelta(hours=1), ip=IP_B)
    store.save_device(moved)
    assert store.device(MAC_A) == moved
    assert store.device_by_ip(IP_B) == moved
    assert store.device_by_ip(IP_A) is None


def test_device_by_ip_prefers_most_recent(store: Store) -> None:
    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0, ip=IP_A))
    newer = Device(mac=MAC_B, first_seen=T0, last_seen=T0 + timedelta(hours=1), ip=IP_A)
    store.save_device(newer)
    assert store.device_by_ip(IP_A) == newer


def test_naive_datetimes_are_rejected(store: Store) -> None:
    with pytest.raises(ValueError, match="Zeitzone"):
        store.save_device(Device(mac=MAC_A, first_seen=datetime(2026, 1, 1), last_seen=T0))


def test_record_domain_reports_first_time_only(store: Store) -> None:
    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0))
    assert store.record_domain(MAC_A, "example.com", T0) is True
    assert store.record_domain(MAC_A, "example.com", T0) is False
    assert store.record_domain(MAC_A, "example.com", T0 + timedelta(hours=1)) is False
    assert store.record_domain(MAC_A, "example.org", T0) is True
    assert store.device_domains(MAC_A) == ["example.com", "example.org"]


def _incident(status: IncidentStatus, updated: datetime, fp: str) -> Incident:
    return Incident(
        id=None,
        fingerprint=fp,
        rule="new_device",
        severity=Severity.LOW,
        title="t",
        status=status,
        created_at=T0,
        updated_at=updated,
        details={"a": "b"},
    )


def test_incident_roundtrip_and_status_filter(store: Store) -> None:
    saved = store.save_incident(_incident(IncidentStatus.NEW, T0, "fp1"))
    assert saved.id is not None
    assert store.incident_by_fingerprint("fp1") == saved
    store.save_incident(_incident(IncidentStatus.RESOLVED, T0, "fp2"))
    assert [i.fingerprint for i in store.incidents(frozenset({IncidentStatus.NEW}))] == ["fp1"]
    assert len(store.incidents()) == 2


def test_purge_keeps_open_and_recent_incidents(store: Store) -> None:
    old = T0 - timedelta(days=60)
    store.save_incident(_incident(IncidentStatus.RESOLVED, old, "old-resolved"))
    store.save_incident(_incident(IncidentStatus.IGNORED, old, "old-ignored"))
    store.save_incident(_incident(IncidentStatus.NEW, old, "old-open"))
    store.save_incident(_incident(IncidentStatus.RESOLVED, T0, "recent-resolved"))
    assert store.purge_closed_incidents(older_than=T0 - timedelta(days=30)) == 2
    assert {i.fingerprint for i in store.incidents()} == {"old-open", "recent-resolved"}


def test_cursor_roundtrip(store: Store) -> None:
    assert store.cursor("adguardhome") is None
    store.set_cursor("adguardhome", "2026-11-01T12:00:00+00:00")
    store.set_cursor("adguardhome", "2026-11-01T13:00:00+00:00")
    assert store.cursor("adguardhome") == "2026-11-01T13:00:00+00:00"


def test_transaction_rolls_back_on_error(store: Store) -> None:
    with pytest.raises(RuntimeError), store.transaction():
        store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0))
        raise RuntimeError("boom")
    assert store.device(MAC_A) is None


def test_file_database_persists_and_rejects_newer_schema(tmp_path: Path) -> None:
    path = tmp_path / "aluco.db"
    s = Store(path)
    s.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0))
    s.close()

    s = Store(path)
    assert s.device(MAC_A) is not None
    s._db.execute("PRAGMA user_version = 99")
    s.close()
    with pytest.raises(RuntimeError, match="neuer"):
        Store(path)


def test_migration_v10_marks_existing_incidents_as_skipped(tmp_path: Path) -> None:
    """#110: nach dem Update keine Welle alter Meldungen."""
    path = tmp_path / "old.db"
    s = Store(path)
    old = s.save_incident(
        Incident(id=None, fingerprint="fp", rule="new_device", severity=Severity.HIGH,
                 title="alt", status=IncidentStatus.NEW, created_at=T0, updated_at=T0)
    )  # fmt: skip
    undo_since_v10(s._db)
    s._db.execute("PRAGMA user_version = 9")
    s.close()
    s = Store(path)
    assert s.notify_state(old.id or 0) is NotifyState.SKIPPED
    assert s.pending_notifications() == []
    s.close()


def _domain_counts(store: Store, since: datetime, until: datetime) -> dict[str, int]:
    return {d: n for d, _, n, _ in store.device_domain_stats(MAC_A, since=since, until=until) if n}


def test_domain_stats_respect_both_bounds_in_utc_days(store: Store) -> None:
    """#115: eine Abfrage für den 10. liefert keine Domain vom 12. mehr."""
    from datetime import UTC

    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0))
    day = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    for offset, name in ((-1, "d09.example"), (0, "d10.example"), (1, "d11.example"),
                         (2, "d12.example")):  # fmt: skip
        at = day + timedelta(days=offset)
        store.record_domain(MAC_A, name, at)
        store.count_query(MAC_A, name, at, blocked=False)

    # innerhalb eines UTC-Tages
    assert set(_domain_counts(store, day - timedelta(hours=2), day + timedelta(hours=2))) == {
        "d10.example"
    }
    # über zwei UTC-Tage: beide angeschnittenen Tage zählen
    assert set(_domain_counts(store, day + timedelta(hours=8), day + timedelta(hours=16))) == {
        "d10.example",
        "d11.example",
    }
    # endet genau um 00:00 UTC: der dann beginnende Tag zählt nicht
    midnight = datetime(2026, 12, 11, tzinfo=UTC)
    assert set(_domain_counts(store, day, midnight)) == {"d10.example"}
    # lokaler Tag (UTC+1): 10.12. 00:00–24:00 Berlin = 9.12. 23:00 – 10.12. 23:00 UTC
    from zoneinfo import ZoneInfo

    berlin = ZoneInfo("Europe/Berlin")
    start = datetime(2026, 12, 10, tzinfo=berlin)
    got = set(_domain_counts(store, start, start + timedelta(days=1)))
    assert got == {"d09.example", "d10.example"}  # Rand vorne, aber nie der 12.


# --- Schema v13: Herkunft der Sperre, zuletzt gehaltene Adresse ------------------------


def test_migration_v13_keeps_data_and_marks_existing_blocks_as_legacy(tmp_path: Path) -> None:
    """Synthetische Datenbank v12 → v13: nur neue Spalten, bestehende Zeilen unverändert."""
    path = tmp_path / "old.db"
    s = Store(path)
    s.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0, ip=IP_A, name="TV"))
    s.record_domain(MAC_A, "example.com", T0)
    s.save_block(MAC_A, IP_A, T0, None)
    for statement in UNDO_V13:
        s._db.execute(statement)
    s._db.execute("PRAGMA user_version = 12")
    before = "\n".join(s._db.iterdump())
    s.close()

    s = Store(path)
    block = s.block(MAC_A)
    assert block is not None and block["ip"] == IP_A and block["blocked_at"] == T0
    assert block["origin"] is BlockOrigin.LEGACY and block["state"] is BlockState.ACTIVE
    device = s.device(MAC_A)
    assert device is not None and device.ip == IP_A and device.name == "TV"
    assert s.device_domains(MAC_A) == ["example.com"] and s.former_holders(IP_A) == []
    for statement in UNDO_V13:  # Rückbau liefert wieder genau den alten Stand
        s._db.execute(statement)
    s._db.execute("PRAGMA user_version = 12")
    assert "\n".join(s._db.iterdump()) == before
    s.close()


def test_migration_v14_keeps_blocks_and_adds_no_second_address(tmp_path: Path) -> None:
    """Synthetische Datenbank v13 → v14: Adresse, Herkunft und Zustand bleiben gleich."""
    path = tmp_path / "old.db"
    s = Store(path)
    rows = {
        "00:00:5e:00:53:a1": (IP_A, BlockOrigin.ALUCO, BlockState.ACTIVE),
        "00:00:5e:00:53:a2": (IP_B, BlockOrigin.LEGACY, BlockState.CONFLICT),
        "00:00:5e:00:53:a3": ("192.0.2.30", BlockOrigin.PREEXISTING, BlockState.PENDING),
        "00:00:5e:00:53:a4": ("192.0.2.31", BlockOrigin.ALUCO, BlockState.RELEASE_FAILED),
    }
    for mac, (ip, origin, state) in rows.items():
        s.save_device(Device(mac=mac, first_seen=T0, last_seen=T0, ip=ip))
        s.put_block(mac, ip, T0, 7, origin, state)
    for statement in UNDO_V14:
        s._db.execute(statement)
    s._db.execute("PRAGMA user_version = 13")
    before = "\n".join(s._db.iterdump())
    s.close()

    s = Store(path)
    for mac, (ip, origin, state) in rows.items():
        assert s.block(mac) == {
            "device_mac": mac,
            "ip": ip,
            "blocked_at": T0,
            "incident_id": 7,
            "origin": origin,
            "state": state,
            "other_ip": None,
            "other_origin": None,
        }
    for statement in UNDO_V14:
        s._db.execute(statement)
    s._db.execute("PRAGMA user_version = 13")
    assert "\n".join(s._db.iterdump()) == before
    s.close()


def test_migration_v15_starts_with_the_last_sighting(tmp_path: Path) -> None:
    """v14 → v15: Adresse belegt ab der letzten Sichtung, offline oder ohne Adresse gar nicht."""
    path = tmp_path / "old.db"
    s = Store(path)
    seen = T0 + timedelta(days=3)
    rows: list[tuple[str, str | None, bool | None, datetime | None]] = [
        ("00:00:5e:00:53:a1", IP_A, True, seen),
        ("00:00:5e:00:53:a2", IP_B, None, seen),
        ("00:00:5e:00:53:a3", "192.0.2.30", False, None),
        ("00:00:5e:00:53:a4", None, True, None),
    ]
    for mac, ip, online, _ in rows:
        s.save_device(Device(mac=mac, first_seen=T0, last_seen=seen, ip=ip, online=online))
    s._db.execute("ALTER TABLE devices DROP COLUMN ip_since")
    s._db.execute("PRAGMA user_version = 14")
    before = "\n".join(s._db.iterdump())
    s.close()

    s = Store(path)
    for mac, ip, online, since in rows:
        device = s.device(mac)
        assert device is not None and (device.ip, device.online) == (ip, online)
        assert device.ip_since == since
    s._db.execute("ALTER TABLE devices DROP COLUMN ip_since")
    s._db.execute("PRAGMA user_version = 14")
    assert "\n".join(s._db.iterdump()) == before
    s.close()


def test_block_origin_is_set_once(store: Store) -> None:
    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0, ip=IP_A))
    store.save_block(MAC_A, IP_A, T0, None, BlockOrigin.ALUCO)
    store.save_block(MAC_A, IP_B, T0, None)  # Adresse nachgeführt: Herkunft bleibt
    block = store.block(MAC_A)
    assert block is not None and block["ip"] == IP_B and block["origin"] is BlockOrigin.ALUCO


def test_given_up_address_is_remembered(store: Store) -> None:
    engine = Engine(store)
    engine.process([DeviceSighting(mac=MAC_A, at=T0, ip=IP_A)], now=T0)
    assert store.former_holders(IP_A) == []
    # Ein anderes Gerät übernimmt die Adresse.
    later = T0 + timedelta(minutes=5)
    engine.process([DeviceSighting(mac=MAC_B, at=later, ip=IP_A)], now=later)
    assert [d.mac for d in store.former_holders(IP_A)] == [MAC_A]
    # Das Gerät wechselt selbst die Adresse.
    engine.process([DeviceSighting(mac=MAC_B, at=later, ip=IP_B)], now=later)
    assert {d.mac for d in store.former_holders(IP_A)} == {MAC_A, MAC_B}
    # Wer die Adresse wieder hält, ist kein früherer Inhaber mehr.
    engine.process([DeviceSighting(mac=MAC_A, at=later, ip=IP_A)], now=later)
    assert [d.mac for d in store.former_holders(IP_A)] == [MAC_B]
