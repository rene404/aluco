"""Speicher auf Basis von SQLite (Standardbibliothek, keine Abhängigkeit)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aluco.ai import Assessment
from aluco.model import (
    BEHAVIOUR_RULES,
    HARMLESS_RULES,
    RULE_HOLDS_BEHAVIOUR,
    AiState,
    BlockOrigin,
    BlockState,
    Device,
    Event,
    EventKind,
    HistoryEntry,
    HistoryKind,
    Incident,
    IncidentStatus,
    NotifyState,
    Severity,
    TrustLevel,
)
from aluco.policy import AI_TRUST, DNS_TRUST, RELEASED_RULES

SCHEMA_VERSION = 15

_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac         TEXT PRIMARY KEY,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    ip          TEXT,
    hostname    TEXT,
    vendor      TEXT,
    name        TEXT,
    trust       TEXT NOT NULL,
    protected   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS devices_ip ON devices(ip);

CREATE TABLE IF NOT EXISTS device_domains (
    mac         TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
    domain      TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    PRIMARY KEY (mac, domain)
);

CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    rule        TEXT NOT NULL,
    severity    INTEGER NOT NULL,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    device_mac  TEXT,
    details     TEXT NOT NULL DEFAULT '{}',
    occurrences INTEGER NOT NULL DEFAULT 1,
    note        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS incidents_status ON incidents(status, severity);

CREATE TABLE IF NOT EXISTS cursors (
    source      TEXT PRIMARY KEY,
    position    TEXT NOT NULL
);
"""

# v2: Online-Status und Notiz, Chronik, DNS-Statistik (nur Zahlen pro Stunde/Tag).
_SCHEMA_V2 = """
ALTER TABLE devices ADD COLUMN online INTEGER;
ALTER TABLE devices ADD COLUMN notes TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          TEXT NOT NULL,
    kind        TEXT NOT NULL,
    title       TEXT NOT NULL,
    device_mac  TEXT,
    detail      TEXT NOT NULL DEFAULT '',
    severity    INTEGER
);
CREATE INDEX IF NOT EXISTS events_at ON events(at);

-- Anfragen pro Gerät und Stunde; mac '' = Client keinem Gerät zuordenbar
CREATE TABLE IF NOT EXISTS dns_hourly (
    hour        TEXT NOT NULL,
    mac         TEXT NOT NULL,
    total       INTEGER NOT NULL DEFAULT 0,
    blocked     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour, mac)
);

-- Anfragen pro Gerät, Hauptdomain und Tag (UTC)
CREATE TABLE IF NOT EXISTS domain_daily (
    day         TEXT NOT NULL,
    mac         TEXT NOT NULL,
    domain      TEXT NOT NULL,
    total       INTEGER NOT NULL DEFAULT 0,
    blocked     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, mac, domain)
);
CREATE INDEX IF NOT EXISTS domain_daily_mac ON domain_daily(mac, day);
"""

# v3: KI-Vorbewertung pro Vorfall (wird mit dem Vorfall gelöscht).
_SCHEMA_V3 = """
CREATE TABLE IF NOT EXISTS ai_assessments (
    incident_id INTEGER PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
    created_at  TEXT NOT NULL,
    model       TEXT NOT NULL,
    verdict     TEXT NOT NULL,
    risk        TEXT NOT NULL,
    action      TEXT NOT NULL,
    summary     TEXT NOT NULL,
    reasons     TEXT NOT NULL DEFAULT '[]'
);
"""

# v4: Laptop-Agent (osquery): Agenten mit Token und gesehene Einträge (Ports, Autostart …).
_SCHEMA_V4 = """
CREATE TABLE IF NOT EXISTS agents (
    device_mac     TEXT PRIMARY KEY REFERENCES devices(mac) ON DELETE CASCADE,
    token_hash     TEXT NOT NULL UNIQUE,
    created_at     TEXT NOT NULL,
    last_report_at TEXT,
    hostname       TEXT,
    os             TEXT,
    posture        TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS host_items (
    device_mac  TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    key         TEXT NOT NULL,
    data        TEXT NOT NULL DEFAULT '{}',
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    PRIMARY KEY (device_mac, kind, key)
);
"""

# v5: über die Firewall getrennte Geräte.
_SCHEMA_V5 = """
CREATE TABLE IF NOT EXISTS blocks (
    device_mac  TEXT PRIMARY KEY REFERENCES devices(mac) ON DELETE CASCADE,
    ip          TEXT NOT NULL,
    blocked_at  TEXT NOT NULL,
    incident_id INTEGER
);
"""

# v6: Verlauf je Vorfall für die Regel-Qualität (#28). Ohne Gerät, Domain oder Titel –
# nur Regel, Zeitpunkt und Status –, darum länger aufbewahrt als die Vorfälle selbst.
_SCHEMA_V6 = """
CREATE TABLE IF NOT EXISTS incident_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          TEXT NOT NULL,
    incident_id INTEGER NOT NULL,
    rule        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    status      TEXT NOT NULL,
    manual      INTEGER NOT NULL DEFAULT 0,
    ai_verdict  TEXT
);
CREATE INDEX IF NOT EXISTS incident_history_at ON incident_history(at);
INSERT INTO incident_history (at, incident_id, rule, kind, status)
    SELECT created_at, id, rule, 'opened', 'new' FROM incidents;
"""

# v7: sprachneutrale Merkmale für Ereignisse (#29) – Titel sind übersetzt und werden nicht mehr
# ausgewertet. Bestehende (deutsche) Einträge werden einmalig eingeordnet.
_SCHEMA_V7 = """
ALTER TABLE events ADD COLUMN tag TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN subject TEXT NOT NULL DEFAULT '';
UPDATE events SET tag = 'source_down', subject = substr(title, 1, length(title) - 17)
    WHERE kind = 'source' AND title LIKE '% nicht erreichbar';
UPDATE events SET tag = 'source_up', subject = substr(title, 1, length(title) - 18)
    WHERE kind = 'source' AND title LIKE '% wieder erreichbar';
UPDATE events SET tag = 'disk_low' WHERE kind = 'source' AND title = 'Speicherplatz knapp';
UPDATE events SET tag = 'disk_ok'
    WHERE kind = 'source' AND title = 'Speicherplatz wieder ausreichend';
UPDATE events SET tag = 'resolved'
    WHERE kind = 'incident_status' AND title LIKE 'Vorfall erledigt:%';
UPDATE events SET tag = 'ignored'
    WHERE kind = 'incident_status' AND title LIKE 'Vorfall ignoriert:%';
UPDATE events SET tag = 'investigating'
    WHERE kind = 'incident_status' AND title LIKE 'Vorfall in Prüfung:%';
UPDATE events SET tag = 'new'
    WHERE kind = 'incident_status' AND title LIKE 'Vorfall wieder geöffnet:%';
UPDATE events SET tag = 'disconnected'
    WHERE kind = 'incident_status'
      AND (title LIKE 'Vorfall getrennt:%' OR title LIKE '% über die Firewall getrennt');
UPDATE events SET tag = 'released'
    WHERE kind = 'incident_status' AND title LIKE '% wieder freigegeben';
"""

# v8: Laptop-Agent – welche Arten (port, autostart, login) seit wann gelernt sind.
# Bestehende Agenten: ab dem ersten gespeicherten Eintrag jeder Art.
_SCHEMA_V8 = """
ALTER TABLE agents ADD COLUMN learned TEXT NOT NULL DEFAULT '{}';
UPDATE agents SET learned = COALESCE((
    SELECT json_group_object(kind, first) FROM (
        SELECT device_mac, kind, MIN(first_seen) AS first FROM host_items
        GROUP BY device_mac, kind
    ) AS k WHERE k.device_mac = agents.device_mac
), '{}');
"""

# v9: Laptop-Agent – ausgehende Verbindungen und Datenmenge pro Programm (#75). Verbindungen
# zusammengefasst (Programm, Ziel, Port), Bytes stundenweise; dazu der letzte Zählerstand je
# Prozess (nettop zählt seit Prozessstart), um die Menge zwischen zwei Berichten zu berechnen.
_SCHEMA_V9 = """
ALTER TABLE agents ADD COLUMN counters TEXT NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS agent_connections (
    device_mac  TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
    program     TEXT NOT NULL,
    remote      TEXT NOT NULL,
    port        INTEGER NOT NULL,
    protocol    TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    seen        INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (device_mac, program, remote, port, protocol)
);
CREATE INDEX IF NOT EXISTS agent_connections_last ON agent_connections(last_seen);
CREATE TABLE IF NOT EXISTS agent_traffic (
    device_mac  TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
    hour        TEXT NOT NULL,
    program     TEXT NOT NULL,
    bytes_in    INTEGER NOT NULL DEFAULT 0,
    bytes_out   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (device_mac, hour, program)
);
CREATE INDEX IF NOT EXISTS agent_traffic_hour ON agent_traffic(hour);
"""

# v10: Push-Meldung je Vorfall (#110), damit auch Vorfälle aus Agent-Berichten gemeldet werden
# und fehlgeschlagene Zustellungen im nächsten Lauf erneut versucht werden. Bestehende Vorfälle
# gelten als übersprungen – nach dem Update kommt keine Welle alter Meldungen.
_SCHEMA_V10 = """
ALTER TABLE incidents ADD COLUMN notify TEXT NOT NULL DEFAULT 'skipped';
ALTER TABLE incidents ADD COLUMN notified_at TEXT;
CREATE INDEX IF NOT EXISTS incidents_notify_pending ON incidents(notify) WHERE notify = 'pending';
"""

# v11: Version des Laptop-Agents (#113) – Agenten vor v3 erheben Verbindungen und Datenmenge
# ohne lokale Freigabe; das Dashboard weist darauf hin.
_SCHEMA_V11 = """
ALTER TABLE agents ADD COLUMN version TEXT;
"""

# v12: KI-Vorbewertung je Vorfall (#116), damit auch Vorfälle aus Agent-Berichten bewertet und
# Fehlversuche begrenzt wiederholt werden. Bestehende Vorfälle gelten als übersprungen.
_SCHEMA_V12 = """
ALTER TABLE incidents ADD COLUMN ai TEXT NOT NULL DEFAULT 'skipped';
ALTER TABLE incidents ADD COLUMN ai_attempts INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS incidents_ai_pending ON incidents(ai) WHERE ai = 'pending';
"""

# v13: Eine Sperre gehört zu einer Adresse, nicht nur zu einem Gerät. Herkunft und Zustand je
# Sperre; bestehende Sperren gelten als "legacy" (Herkunft ungeklärt), Aluco entfernt sie nie
# von selbst. Dazu die zuletzt abgegebene Adresse je Gerät: Die Adresse, die ein geschütztes
# Gerät zuletzt hielt, wird nicht gesperrt. Nur neue Spalten, bestehende Daten bleiben.
_SCHEMA_V13 = """
ALTER TABLE blocks ADD COLUMN origin TEXT NOT NULL DEFAULT 'legacy';
ALTER TABLE blocks ADD COLUMN state TEXT NOT NULL DEFAULT 'active';
ALTER TABLE devices ADD COLUMN last_ip TEXT;
ALTER TABLE devices ADD COLUMN last_ip_at TEXT;
CREATE INDEX IF NOT EXISTS devices_last_ip ON devices(last_ip) WHERE last_ip IS NOT NULL;
"""

# v14: Während eine Sperre ihrem Gerät auf eine neue Adresse folgt, stehen zwei Adressen im
# Alias. ``other_ip`` ist die zweite, bis sie nachweislich entfernt ist. Nur neue Spalten.
_SCHEMA_V14 = """
ALTER TABLE blocks ADD COLUMN other_ip TEXT;
ALTER TABLE blocks ADD COLUMN other_origin TEXT;
"""

# v15: Seit wann ein Gerät seine Adresse ohne Unterbrechung hält. Ältere DNS-Anfragen gehören
# ihm nicht. Bestehende Geräte: ab der letzten Sichtung, davor ist nichts belegt.
_SCHEMA_V15 = """
ALTER TABLE devices ADD COLUMN ip_since TEXT;
UPDATE devices SET ip_since = last_seen WHERE ip IS NOT NULL AND online IS NOT 0;
"""

_MIGRATIONS = {
    1: _SCHEMA, 2: _SCHEMA_V2, 3: _SCHEMA_V3, 4: _SCHEMA_V4, 5: _SCHEMA_V5, 6: _SCHEMA_V6,
    7: _SCHEMA_V7, 8: _SCHEMA_V8, 9: _SCHEMA_V9, 10: _SCHEMA_V10, 11: _SCHEMA_V11,
    12: _SCHEMA_V12, 13: _SCHEMA_V13, 14: _SCHEMA_V14, 15: _SCHEMA_V15,
}  # fmt: skip


def hour_key(at: datetime) -> str:
    return at.astimezone(UTC).strftime("%Y-%m-%dT%H:00:00+00:00")


def day_key(at: datetime) -> str:
    return at.astimezone(UTC).strftime("%Y-%m-%d")


def _ts(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise ValueError("Zeitangaben müssen eine Zeitzone haben")
    return dt.isoformat()


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value)


# Vorfälle zu Verhalten nur ausliefern, solange die heutige Einstufung des Geräts sie freigibt
# (``policy.may_use``) – auch wenn sie davor gespeichert wurden (#112, Herabstufung, Altdaten).
# Nur feste Regel- und Stufennamen, keine Eingaben. In jeder Abfrage heißt die Tabelle
# ``incidents``, damit der Verweis auf das Gerät eindeutig ist.
def _sql_list(values: Iterable[str]) -> str:
    return ",".join(f"'{v}'" for v in sorted(values)) or "NULL"


_HOLDS_BEHAVIOUR = f"incidents.rule NOT IN ({_sql_list(HARMLESS_RULES)})"  # auch unbekannte Regeln
_RELEASED = " OR ".join(
    f"(d.trust = '{trust.value}' AND incidents.rule IN ({_sql_list(rules)}))"
    for trust, rules in RELEASED_RULES.items()
    if rules
)
_VISIBLE = f"""(NOT {_HOLDS_BEHAVIOUR} OR EXISTS (
    SELECT 1 FROM devices d WHERE d.mac = incidents.device_mac AND ({_RELEASED})
))"""  # noqa: S608
# KI-Bewertungen nur zu sichtbaren Vorfällen, und nur solange das Gerät für die KI freigegeben
# ist: Der Text kann andere Vorfälle des Geräts erwähnen.
_VISIBLE_ASSESSMENT = f"""incident_id IN (
    SELECT id FROM incidents WHERE {_VISIBLE} AND (device_mac IS NULL OR device_mac IN (
        SELECT mac FROM devices WHERE trust IN ({_sql_list(AI_TRUST)})))
)"""  # noqa: S608
# Auswertungen über alle Geräte (aktivste Geräte, meistblockierte Domains): nur Daten von
# Geräten, deren DNS-Daten freigegeben sind – gespeicherte Altdaten anderer bleiben außen vor.
_DNS_RELEASED = f"mac IN (SELECT mac FROM devices WHERE trust IN ({_sql_list(DNS_TRUST)}))"  # noqa: S608
# Chronik: Vorfall-Ereignisse nennen z. B. angefragte Domains, speichern aber keine Regel.
# Verborgen ist, was zu einem ausgeblendeten Vorfall passt. Bei Geräten, für die nicht jede Regel
# freigegeben ist, muss es außerdem zu einem sichtbaren passen. Meldungen zur Firewallsperre
# bleiben immer. Ein Gerät, für das jede Regel freigegeben ist, kann nur Vorfälle unbekannter
# Regeln verbergen. Gibt es davon keinen (der Normalfall), entfällt der Vergleich der Titel.
# "disconnected" tragen zwei Ereignisse: der Statuswechsel des Vorfalls (Detail leer oder
# Notiz) und die Meldung zur Sperre, erkennbar an der Adresse im Detail ("IP …").
_RESTRICTED = _sql_list(t for t, rules in RELEASED_RULES.items() if rules != BEHAVIOUR_RULES)
_ALL_RELEASED = _sql_list(t for t, rules in RELEASED_RULES.items() if rules == BEHAVIOUR_RULES)
_UNKNOWN_RULE = f"incidents.rule NOT IN ({_sql_list(RULE_HOLDS_BEHAVIOUR)})"
_EVENT_INCIDENT = """EXISTS (
    SELECT 1 FROM incidents
    WHERE incidents.device_mac IS events.device_mac
      AND incidents.title != ''
      AND instr(events.title, incidents.title) > 0
      AND {condition}
)"""
_HIDE_BEHAVIOUR_EVENTS = f"""NOT (
    kind IN ('incident', 'incident_status')
    AND tag NOT IN ('released', 'block_missing', 'block_protected', 'block_released',
                    'block_conflict', 'release_failed', 'disconnect_undone',
                    'disconnect_unfinished', 'follow_failed', 'move_unfinished',
                    'block_excluded', 'block_renewed')
    AND NOT (tag = 'disconnected' AND detail LIKE 'IP %')
    AND ((EXISTS (SELECT 1 FROM incidents WHERE {_UNKNOWN_RULE})
          AND {_EVENT_INCIDENT.format(condition=_UNKNOWN_RULE)})
         OR ((device_mac IS NULL
              OR device_mac NOT IN (SELECT mac FROM devices WHERE trust IN ({_ALL_RELEASED})))
             AND {_EVENT_INCIDENT.format(condition="NOT " + _VISIBLE)})
         OR (device_mac IS NOT NULL
             AND device_mac IN (SELECT mac FROM devices WHERE trust IN ({_RESTRICTED}))
             AND NOT {_EVENT_INCIDENT.format(condition=_VISIBLE)}))
)"""  # noqa: S608


class Store:
    def __init__(self, path: str | Path = ":memory:", read_only: bool = False) -> None:
        if read_only:
            # Nur lesen (MCP-Server): SQLite verweigert jeden Schreibversuch selbst.
            uri = f"file:{Path(path).resolve()}?mode=ro"
            self._db = sqlite3.connect(uri, uri=True, isolation_level=None)
        else:
            self._db = sqlite3.connect(path, isolation_level=None)  # Transaktionen explizit
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        if read_only:
            version = self._db.execute("PRAGMA user_version").fetchone()[0]
            if version != SCHEMA_VERSION:
                raise RuntimeError(
                    f"Datenbank hat Schema v{version}, erwartet v{SCHEMA_VERSION} – "
                    "erst den Aluco-Dienst starten"
                )
            return
        if str(path) != ":memory:":
            self._db.execute("PRAGMA journal_mode = WAL")
        self._migrate()

    def close(self) -> None:
        self._db.close()

    def backup_to(self, target: str | Path) -> None:
        """Konsistente Kopie im laufenden Betrieb (SQLite-Online-Backup)."""
        dest = sqlite3.connect(target)
        try:
            self._db.backup(dest)
        finally:
            dest.close()

    @contextmanager
    def transaction(self, *, immediate: bool = False) -> Iterator[None]:
        """``immediate`` nimmt die Schreibsperre sofort: Was darin gelesen wird, ändert bis
        zum Schreiben kein anderer Prozess."""
        self._db.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
        try:
            yield
            self._db.execute("COMMIT")
        except BaseException:
            if self._db.in_transaction:  # auch nach einem gescheiterten COMMIT
                self._db.execute("ROLLBACK")
            raise

    def _migrate(self) -> None:
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(f"Datenbank ist neuer (v{version}) als diese Aluco-Version")
        for target in range(version + 1, SCHEMA_VERSION + 1):
            # Jede Stufe atomar: Schema-Änderung und Versionsnummer gemeinsam.
            script = _MIGRATIONS[target]
            self._db.executescript(f"BEGIN; {script} PRAGMA user_version = {target}; COMMIT;")

    # --- Geräte -------------------------------------------------------------------

    def device(self, mac: str) -> Device | None:
        row = self._db.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
        return _device(row) if row else None

    def device_by_ip(self, ip: str) -> Device | None:
        row = self._db.execute(
            "SELECT * FROM devices WHERE ip = ? ORDER BY last_seen DESC LIMIT 1", (ip,)
        ).fetchone()
        return _device(row) if row else None

    def release_ip(self, ip: str, keep_mac: str, at: datetime) -> int:
        """IP gehört jetzt ``keep_mac``: bei allen anderen Geräten entfernen (DHCP-Wechsel).

        Wer sie abgibt, behält sie als zuletzt gehaltene Adresse vermerkt.
        """
        return self._db.execute(
            "UPDATE devices SET ip = NULL, ip_since = NULL, last_ip = ip, last_ip_at = ? "
            "WHERE ip = ? AND mac != ?",
            (_ts(at), ip, keep_mac),
        ).rowcount

    def note_former_ip(self, mac: str, ip: str, at: datetime) -> None:
        """Ein Gerät hat selbst die Adresse gewechselt: die alte vermerken."""
        self._db.execute(
            "UPDATE devices SET last_ip = ?, last_ip_at = ? WHERE mac = ?", (ip, _ts(at), mac)
        )

    def former_ip_at(self, mac: str) -> datetime | None:
        """Wann das Gerät die zuletzt gehaltene Adresse abgab."""
        row = self._db.execute("SELECT last_ip_at FROM devices WHERE mac = ?", (mac,)).fetchone()
        return _dt(row[0]) if row and row[0] else None

    def former_holders(self, ip: str) -> list[Device]:
        """Geräte, die ``ip`` zuletzt hielten und sie abgegeben haben, jüngste Abgabe zuerst."""
        rows = self._db.execute(
            "SELECT * FROM devices WHERE last_ip = ? AND (ip IS NULL OR ip != ?) "
            "ORDER BY last_ip_at DESC",
            (ip, ip),
        ).fetchall()
        return [_device(r) for r in rows]

    def devices(self) -> list[Device]:
        rows = self._db.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
        return [_device(r) for r in rows]

    def save_device(self, d: Device) -> Device:
        self._db.execute(
            """
            INSERT INTO devices (mac, first_seen, last_seen, ip, hostname, vendor, name,
                                 trust, protected, online, notes, ip_since)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac) DO UPDATE SET
                first_seen = excluded.first_seen, last_seen = excluded.last_seen,
                ip = excluded.ip, hostname = excluded.hostname, vendor = excluded.vendor,
                name = excluded.name, trust = excluded.trust, protected = excluded.protected,
                online = excluded.online, notes = excluded.notes,
                ip_since = excluded.ip_since
            """,
            (
                d.mac, _ts(d.first_seen), _ts(d.last_seen), d.ip, d.hostname, d.vendor,
                d.name, d.trust.value, int(d.protected),
                None if d.online is None else int(d.online), d.notes,
                None if d.ip_since is None else _ts(d.ip_since),
            ),
        )  # fmt: skip
        return d

    # --- Domains pro Gerät (Grundlage für "neue Domain") --------------------------

    def record_domain(self, mac: str, domain: str, at: datetime) -> bool:
        """Domain für ein Gerät vermerken. True, wenn das Gerät sie zum ersten Mal anfragt."""
        cur = self._db.execute(
            "INSERT INTO device_domains (mac, domain, first_seen, last_seen) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(mac, domain) DO NOTHING",
            (mac, domain, _ts(at), _ts(at)),
        )
        if cur.rowcount == 1:
            return True
        self._db.execute(
            "UPDATE device_domains SET last_seen = max(last_seen, ?) WHERE mac = ? AND domain = ?",
            (_ts(at), mac, domain),
        )
        return False

    def first_domain_at(self, mac: str) -> datetime | None:
        """Seit wann Aluco Domains dieses Geräts kennt; None ohne gespeicherte Domain."""
        row = self._db.execute(
            "SELECT min(first_seen) FROM device_domains WHERE mac = ?", (mac,)
        ).fetchone()
        return _dt(row[0]) if row[0] else None

    def device_domains(self, mac: str) -> list[str]:
        rows = self._db.execute(
            "SELECT domain FROM device_domains WHERE mac = ? ORDER BY domain", (mac,)
        ).fetchall()
        return [r[0] for r in rows]

    def delete_device_domains(self, mac: str) -> int:
        cur = self._db.execute("DELETE FROM device_domains WHERE mac = ?", (mac,))
        return cur.rowcount

    # --- DNS-Statistik (nur Zahlen) ----------------------------------------------

    def count_query(self, mac: str, domain: str | None, at: datetime, blocked: bool) -> None:
        """Eine Anfrage zählen: pro Stunde und – mit Domain – pro Tag und Hauptdomain."""
        b = int(blocked)
        self._db.execute(
            "INSERT INTO dns_hourly (hour, mac, total, blocked) VALUES (?, ?, 1, ?) "
            "ON CONFLICT(hour, mac) DO UPDATE SET total = total + 1, blocked = blocked + ?",
            (hour_key(at), mac, b, b),
        )
        if domain:
            self._db.execute(
                "INSERT INTO domain_daily (day, mac, domain, total, blocked) "
                "VALUES (?, ?, ?, 1, ?) ON CONFLICT(day, mac, domain) "
                "DO UPDATE SET total = total + 1, blocked = blocked + ?",
                (day_key(at), mac, domain, b, b),
            )

    def dns_hourly(
        self, since: datetime, mac: str | None = None
    ) -> list[tuple[datetime, int, int]]:
        """(Stunde, Anfragen, blockiert) ab ``since``; ohne ``mac`` über alle Clients."""
        sql = "SELECT hour, sum(total), sum(blocked) FROM dns_hourly WHERE hour >= ?"
        params: list[str] = [hour_key(since)]
        if mac is not None:
            sql += " AND mac = ?"
            params.append(mac)
        sql += " GROUP BY hour ORDER BY hour"
        return [(_dt(h), t, b) for h, t, b in self._db.execute(sql, params).fetchall()]

    def online_since(self, mac: str) -> datetime | None:
        """Wann das Gerät zuletzt online ging (Ereignis); ``None``, wenn keines gespeichert ist."""
        row = self._db.execute(
            "SELECT max(at) FROM events WHERE device_mac = ? AND kind = ?",
            (mac, EventKind.DEVICE_ONLINE.value),
        ).fetchone()
        return _dt(row[0]) if row and row[0] else None

    def dns_hourly_by_device(self, since: datetime) -> dict[str, dict[datetime, int]]:
        """Pro Gerät: Stunde → Anfragen (für Mini-Verläufe)."""
        out: dict[str, dict[datetime, int]] = {}
        rows = self._db.execute(
            f"SELECT mac, hour, total FROM dns_hourly WHERE hour >= ? AND {_DNS_RELEASED}",  # noqa: S608
            (hour_key(since),),
        ).fetchall()
        for mac, hour, total in rows:
            out.setdefault(mac, {})[_dt(hour)] = total
        return out

    def top_devices(self, since: datetime, limit: int = 5) -> list[tuple[str, int]]:
        rows = self._db.execute(
            f"SELECT mac, sum(total) AS n FROM dns_hourly WHERE hour >= ? AND {_DNS_RELEASED} "  # noqa: S608
            "GROUP BY mac ORDER BY n DESC LIMIT ?",
            (hour_key(since), limit),
        ).fetchall()
        return [(r[0], r[1]) for r in rows]

    def top_blocked_domains(self, since: datetime, limit: int = 5) -> list[tuple[str, int]]:
        rows = self._db.execute(
            "SELECT domain, sum(blocked) AS n FROM domain_daily "  # noqa: S608
            f"WHERE day >= ? AND {_DNS_RELEASED} "
            "GROUP BY domain HAVING n > 0 ORDER BY n DESC LIMIT ?",
            (day_key(since), limit),
        ).fetchall()
        return [(r[0], r[1]) for r in rows]

    def device_domain_stats(
        self, mac: str, since: datetime, until: datetime | None = None
    ) -> list[tuple[str, datetime, int, int]]:
        """(Hauptdomain, zuerst gesehen, Anfragen, blockiert) für ein Gerät, neueste zuerst.

        Gezählt wird je **UTC-Tag**: alle Tage, die sich mit ``[since, until)`` überschneiden.
        Endet der Zeitraum genau um 00:00 UTC, zählt der dann beginnende Tag nicht mit (#115).
        """
        last_day = day_key(until - timedelta(microseconds=1)) if until else "9999-12-31"
        rows = self._db.execute(
            """
            SELECT d.domain, d.first_seen,
                   coalesce(sum(s.total), 0), coalesce(sum(s.blocked), 0)
            FROM device_domains d
            LEFT JOIN domain_daily s
                   ON s.mac = d.mac AND s.domain = d.domain AND s.day >= ? AND s.day <= ?
            WHERE d.mac = ?
            GROUP BY d.domain, d.first_seen
            ORDER BY d.first_seen DESC, d.domain
            """,
            (day_key(since), last_day, mac),
        ).fetchall()
        return [(r[0], _dt(r[1]), r[2], r[3]) for r in rows]

    def delete_device_stats(self, mac: str) -> None:
        self._db.execute("DELETE FROM dns_hourly WHERE mac = ?", (mac,))
        self._db.execute("DELETE FROM domain_daily WHERE mac = ?", (mac,))

    def purge_stats(self, older_than: datetime) -> None:
        self._db.execute("DELETE FROM dns_hourly WHERE hour < ?", (hour_key(older_than),))
        self._db.execute("DELETE FROM domain_daily WHERE day < ?", (day_key(older_than),))

    # --- Chronik ------------------------------------------------------------------

    def add_event(self, e: Event) -> None:
        self._db.execute(
            "INSERT INTO events (at, kind, title, device_mac, detail, severity, tag, subject) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                _ts(e.at), e.kind.value, e.title, e.device_mac, e.detail,
                None if e.severity is None else int(e.severity), e.tag, e.subject,
            ),
        )  # fmt: skip

    def events(
        self,
        limit: int = 50,
        kinds: frozenset[EventKind] | None = None,
        device_mac: str | None = None,
        since: datetime | None = None,
    ) -> list[Event]:
        sql = f"SELECT * FROM events WHERE {_HIDE_BEHAVIOUR_EVENTS}"  # noqa: S608
        params: list[str | int] = []
        if kinds:
            sql += f" AND kind IN ({','.join('?' * len(kinds))})"
            params += sorted(k.value for k in kinds)
        if device_mac is not None:
            sql += " AND device_mac = ?"
            params.append(device_mac)
        if since is not None:
            sql += " AND at > ?"
            params.append(_ts(since))
        sql += " ORDER BY at DESC, id DESC LIMIT ?"
        params.append(limit)
        return [_event(r) for r in self._db.execute(sql, params).fetchall()]

    def delete_device_events(self, mac: str, kinds: frozenset[EventKind]) -> int:
        """Ereignisse eines Geräts löschen (Firmengerät: Vorfälle verraten Verhalten)."""
        if not kinds:
            return 0
        placeholders = ",".join("?" * len(kinds))  # nur Platzhalter, Werte als Parameter
        return self._db.execute(
            f"DELETE FROM events WHERE device_mac = ? AND kind IN ({placeholders})",  # noqa: S608
            (mac, *sorted(k.value for k in kinds)),
        ).rowcount

    def purge_events(self, older_than: datetime) -> int:
        return self._db.execute("DELETE FROM events WHERE at < ?", (_ts(older_than),)).rowcount

    # --- Vorfälle -----------------------------------------------------------------

    def incident_by_id(self, incident_id: int) -> Incident | None:
        row = self._db.execute(
            f"SELECT * FROM incidents WHERE id = ? AND {_VISIBLE}",  # noqa: S608
            (incident_id,),
        ).fetchone()
        return _incident(row) if row else None

    def incident_by_fingerprint(self, fingerprint: str) -> Incident | None:
        row = self._db.execute(
            "SELECT * FROM incidents WHERE fingerprint = ?", (fingerprint,)
        ).fetchone()
        return _incident(row) if row else None

    def incidents(self, statuses: frozenset[IncidentStatus] | None = None) -> list[Incident]:
        sql = f"SELECT * FROM incidents WHERE {_VISIBLE}"  # noqa: S608
        params: tuple[str, ...] = ()
        if statuses:
            sql += f" AND status IN ({','.join('?' * len(statuses))})"
            params = tuple(s.value for s in statuses)
        sql += " ORDER BY severity DESC, updated_at DESC"
        return [_incident(r) for r in self._db.execute(sql, params).fetchall()]

    def save_incident(self, i: Incident) -> Incident:
        values = (
            i.fingerprint, i.rule, int(i.severity), i.title, i.status.value,
            _ts(i.created_at), _ts(i.updated_at), i.device_mac,
            json.dumps(i.details, sort_keys=True), i.occurrences, i.note,
        )  # fmt: skip
        if i.id is None:
            cur = self._db.execute(
                """
                INSERT INTO incidents (fingerprint, rule, severity, title, status, created_at,
                                       updated_at, device_mac, details, occurrences, note)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                values,
            )
            new_id = cur.lastrowid
            assert new_id is not None  # noqa: S101 – sqlite liefert immer eine ID
            return self.incident_by_id(new_id) or i
        self._db.execute(
            """
            UPDATE incidents SET fingerprint = ?, rule = ?, severity = ?, title = ?, status = ?,
                created_at = ?, updated_at = ?, device_mac = ?, details = ?, occurrences = ?,
                note = ?
            WHERE id = ?
            """,
            (*values, i.id),
        )
        return i

    def set_notify(self, incident_id: int, state: NotifyState, at: datetime | None = None) -> None:
        """Push-Status eines Vorfalls setzen; ``at`` nur beim Zustellen."""
        self._db.execute(
            "UPDATE incidents SET notify = ?, notified_at = ? WHERE id = ?",
            (state.value, _ts(at) if at else None, incident_id),
        )

    def notify_state(self, incident_id: int) -> NotifyState | None:
        row = self._db.execute(
            "SELECT notify FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
        return NotifyState(row[0]) if row else None

    def pending_notifications(self) -> list[Incident]:
        """Vorfälle, deren Push-Meldung noch aussteht – wichtigste und älteste zuerst."""
        rows = self._db.execute(
            "SELECT * FROM incidents WHERE notify = ? ORDER BY severity DESC, updated_at",
            (NotifyState.PENDING.value,),
        ).fetchall()
        return [_incident(r) for r in rows]

    def set_ai(self, incident_id: int, state: AiState, attempts: int | None = None) -> None:
        """KI-Status eines Vorfalls setzen; ``PENDING`` beginnt die Fehlversuche bei null."""
        if attempts is None and state is AiState.PENDING:
            attempts = 0
        if attempts is None:
            self._db.execute("UPDATE incidents SET ai = ? WHERE id = ?", (state.value, incident_id))
        else:
            self._db.execute(
                "UPDATE incidents SET ai = ?, ai_attempts = ? WHERE id = ?",
                (state.value, attempts, incident_id),
            )

    def ai_state(self, incident_id: int) -> tuple[AiState, int] | None:
        """KI-Status und bisherige Fehlversuche eines Vorfalls."""
        row = self._db.execute(
            "SELECT ai, ai_attempts FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
        return (AiState(row[0]), int(row[1])) if row else None

    def pending_assessments(self) -> list[tuple[Incident, int]]:
        """Vorfälle, deren KI-Bewertung aussteht, mit ihren Fehlversuchen.

        Erstversuche vor Wiederholungen, darin wichtigste und älteste zuerst.
        """
        rows = self._db.execute(
            "SELECT * FROM incidents WHERE ai = ? ORDER BY ai_attempts, severity DESC, updated_at",
            (AiState.PENDING.value,),
        ).fetchall()
        return [(_incident(r), int(r["ai_attempts"])) for r in rows]

    def delete_behaviour_incidents(self, device_mac: str) -> int:
        """Alle Vorfälle eines Geräts löschen, die nicht ausdrücklich harmlos sind."""
        return self._db.execute(
            f"DELETE FROM incidents WHERE device_mac = ? AND {_HOLDS_BEHAVIOUR}",  # noqa: S608
            (device_mac,),
        ).rowcount

    def purge_closed_incidents(self, older_than: datetime) -> int:
        """Ignorierte/erledigte Vorfälle löschen, die seit ``older_than`` unverändert sind.

        Tritt ein ignorierter Befund weiter auf, wird ``updated_at`` laufend erneuert und
        der Vorfall bleibt erhalten; "ignorieren" geht also nur verloren, wenn der Befund
        die ganze Aufbewahrungsfrist lang nicht mehr aufgetreten ist.
        """
        cur = self._db.execute(
            "DELETE FROM incidents WHERE status IN (?, ?) AND updated_at < ?",
            (IncidentStatus.RESOLVED.value, IncidentStatus.IGNORED.value, _ts(older_than)),
        )
        return cur.rowcount

    # --- Verlauf für die Regel-Qualität ---------------------------------------------

    def add_history(self, h: HistoryEntry) -> None:
        self._db.execute(
            """
            INSERT INTO incident_history (at, incident_id, rule, kind, status, manual, ai_verdict)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                _ts(h.at), h.incident_id, h.rule, h.kind.value, h.status.value,
                int(h.manual), h.ai_verdict,
            ),
        )  # fmt: skip

    def history(self, since: datetime | None = None) -> list[HistoryEntry]:
        """Verlauf ab ``since`` (alles ohne) – plus für jeden Vorfall darin den letzten
        Eintrag davor, damit sich die Zeit bis zur Entscheidung berechnen lässt."""
        if since is None:
            rows = self._db.execute("SELECT * FROM incident_history ORDER BY at, id").fetchall()
        else:
            rows = self._db.execute(
                """
                SELECT * FROM incident_history
                WHERE at >= ?1
                   OR id IN (SELECT MAX(id) FROM incident_history WHERE at < ?1
                             AND incident_id IN (SELECT incident_id FROM incident_history
                                                 WHERE at >= ?1)
                             GROUP BY incident_id)
                ORDER BY at, id
                """,
                (_ts(since),),
            ).fetchall()
        return [_history(r) for r in rows]

    def history_start(self) -> datetime | None:
        row = self._db.execute("SELECT MIN(at) FROM incident_history").fetchone()
        return _dt(row[0]) if row and row[0] else None

    def purge_history(self, older_than: datetime) -> int:
        return self._db.execute(
            "DELETE FROM incident_history WHERE at < ?", (_ts(older_than),)
        ).rowcount

    # --- KI-Vorbewertung ----------------------------------------------------------

    def save_assessment(self, a: Assessment) -> None:
        self._db.execute(
            """
            INSERT INTO ai_assessments (incident_id, created_at, model, verdict, risk, action,
                                        summary, reasons)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                created_at = excluded.created_at, model = excluded.model,
                verdict = excluded.verdict, risk = excluded.risk, action = excluded.action,
                summary = excluded.summary, reasons = excluded.reasons
            """,
            (
                a.incident_id, _ts(a.created_at), a.model, a.verdict, a.risk, a.action,
                a.summary, json.dumps(a.reasons, ensure_ascii=False),
            ),
        )  # fmt: skip
        # Auch eine Bewertung von Hand erledigt die vorgemerkte (#116).
        self._db.execute(
            "UPDATE incidents SET ai = ? WHERE id = ? AND ai = ?",
            (AiState.DONE.value, a.incident_id, AiState.PENDING.value),
        )

    def assessment(self, incident_id: int) -> Assessment | None:
        row = self._db.execute(
            f"SELECT * FROM ai_assessments WHERE incident_id = ? AND {_VISIBLE_ASSESSMENT}",  # noqa: S608
            (incident_id,),
        ).fetchone()
        return _assessment(row) if row else None

    def assessments(self) -> dict[int, Assessment]:
        rows = self._db.execute(
            f"SELECT * FROM ai_assessments WHERE {_VISIBLE_ASSESSMENT}"  # noqa: S608
        ).fetchall()
        return {r["incident_id"]: _assessment(r) for r in rows}

    def delete_device_assessments(self, mac: str) -> int:
        return self._db.execute(
            "DELETE FROM ai_assessments WHERE incident_id IN "
            "(SELECT id FROM incidents WHERE device_mac = ?)",
            (mac,),
        ).rowcount

    # --- Laptop-Agent ---------------------------------------------------------------

    def add_agent(self, mac: str, token_hash: str, at: datetime) -> None:
        self._db.execute(
            "INSERT INTO agents (device_mac, token_hash, created_at) VALUES (?, ?, ?) "
            "ON CONFLICT(device_mac) DO UPDATE SET token_hash = excluded.token_hash, "
            "created_at = excluded.created_at",
            (mac, token_hash, _ts(at)),
        )

    def agent_by_token_hash(self, token_hash: str) -> dict[str, object] | None:
        row = self._db.execute(
            "SELECT * FROM agents WHERE token_hash = ?", (token_hash,)
        ).fetchone()
        return _agent(row) if row else None

    def agent(self, mac: str) -> dict[str, object] | None:
        row = self._db.execute("SELECT * FROM agents WHERE device_mac = ?", (mac,)).fetchone()
        return _agent(row) if row else None

    def agents(self) -> dict[str, dict[str, object]]:
        rows = self._db.execute("SELECT * FROM agents").fetchall()
        return {r["device_mac"]: _agent(r) for r in rows}

    def update_agent_report(
        self,
        mac: str,
        at: datetime,
        hostname: str | None,
        os: str | None,
        posture: dict,
        version: str | None = None,
    ) -> None:
        self._db.execute(
            "UPDATE agents SET last_report_at = ?, hostname = ?, os = ?, posture = ?, "
            "version = ? WHERE device_mac = ?",
            (_ts(at), hostname, os, json.dumps(posture, sort_keys=True), version, mac),
        )

    def delete_agent(self, mac: str) -> int:
        n = self._db.execute("DELETE FROM agents WHERE device_mac = ?", (mac,)).rowcount
        self.delete_agent_data(mac)
        return n

    def delete_agent_data(self, mac: str) -> None:
        """Was ein Agent berichtet hat – die Anmeldung des Agenten bleibt."""
        self._db.execute("DELETE FROM host_items WHERE device_mac = ?", (mac,))
        self.delete_agent_traffic(mac)

    def behaviour_data(self, mac: str) -> tuple[int, int, bool]:
        """Gespeicherte Verhaltensdaten eines Geräts, auch ausgeblendete.

        ``(Domains, Vorfälle zu Verhalten oder unbekannten Regeln, sonstiges)`` – sonstiges heißt
        DNS-Statistik oder Agentendaten.
        """
        domains = self._db.execute(
            "SELECT COUNT(*) FROM device_domains WHERE mac = ?", (mac,)
        ).fetchone()[0]
        incidents = self._db.execute(
            f"SELECT COUNT(*) FROM incidents WHERE device_mac = ? AND {_HOLDS_BEHAVIOUR}",  # noqa: S608
            (mac,),
        ).fetchone()[0]
        other = any(
            self._db.execute(
                f"SELECT 1 FROM {table} WHERE {column} = ? LIMIT 1",  # noqa: S608 – feste Namen
                (mac,),
            ).fetchone()
            for table, column in (
                ("dns_hourly", "mac"),
                ("domain_daily", "mac"),
                ("host_items", "device_mac"),
                ("agent_connections", "device_mac"),
                ("agent_traffic", "device_mac"),
            )
        )
        return int(domains), int(incidents), other

    # --- Laptop-Agent: Datenverkehr (#75) -------------------------------------------

    def agent_counters(self, mac: str) -> dict[str, Any]:
        """Letzter nettop-Stand: ``{"at": ISO-Zeit, "procs": {"name.pid": [ein, aus]}}``."""
        row = self._db.execute(
            "SELECT counters FROM agents WHERE device_mac = ?", (mac,)
        ).fetchone()
        return json.loads(row["counters"]) if row else {}

    def set_agent_counters(self, mac: str, counters: dict[str, Any]) -> None:
        self._db.execute(
            "UPDATE agents SET counters = ? WHERE device_mac = ?",
            (json.dumps(counters, sort_keys=True, ensure_ascii=False), mac),
        )

    def connection_first_seen(
        self, mac: str, program: str, remote: str, port: int, protocol: str
    ) -> datetime | None:
        row = self._db.execute(
            "SELECT first_seen FROM agent_connections WHERE device_mac = ? AND program = ? "
            "AND remote = ? AND port = ? AND protocol = ?",
            (mac, program, remote, port, protocol),
        ).fetchone()
        return _dt(row[0]) if row else None

    def record_connection(
        self, mac: str, program: str, remote: str, port: int, protocol: str, at: datetime
    ) -> bool:
        """Verbindung vermerken. True, wenn das Ziel für dieses Programm neu ist."""
        cur = self._db.execute(
            "INSERT INTO agent_connections "
            "(device_mac, program, remote, port, protocol, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(device_mac, program, remote, port, protocol) DO NOTHING",
            (mac, program, remote, port, protocol, _ts(at), _ts(at)),
        )
        if cur.rowcount == 1:
            return True
        self._db.execute(
            "UPDATE agent_connections SET last_seen = ?, seen = seen + 1 "
            "WHERE device_mac = ? AND program = ? AND remote = ? AND port = ? AND protocol = ?",
            (_ts(at), mac, program, remote, port, protocol),
        )
        return False

    def connections(self, mac: str, since: datetime, limit: int = 200) -> list[dict[str, object]]:
        """Verbindungen, zuletzt gesehen seit ``since`` – neueste Ziele zuerst."""
        rows = self._db.execute(
            "SELECT * FROM agent_connections WHERE device_mac = ? AND last_seen >= ? "
            "ORDER BY first_seen DESC, program, remote LIMIT ?",
            (mac, _ts(since), limit),
        ).fetchall()
        return [
            {
                "program": r["program"],
                "remote": r["remote"],
                "port": r["port"],
                "protocol": r["protocol"],
                "first_seen": _dt(r["first_seen"]),
                "last_seen": _dt(r["last_seen"]),
                "seen": r["seen"],
            }
            for r in rows
        ]

    def add_traffic(
        self, mac: str, at: datetime, program: str, bytes_in: int, bytes_out: int
    ) -> tuple[int, int]:
        """Bytes zur Stunde addieren; liefert die Summe (ein, aus) dieser Stunde."""
        hour = hour_key(at)
        self._db.execute(
            "INSERT INTO agent_traffic (device_mac, hour, program, bytes_in, bytes_out) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(device_mac, hour, program) DO UPDATE SET "
            "bytes_in = bytes_in + excluded.bytes_in, bytes_out = bytes_out + excluded.bytes_out",
            (mac, hour, program, bytes_in, bytes_out),
        )
        row = self._db.execute(
            "SELECT bytes_in, bytes_out FROM agent_traffic "
            "WHERE device_mac = ? AND hour = ? AND program = ?",
            (mac, hour, program),
        ).fetchone()
        return int(row["bytes_in"]), int(row["bytes_out"])

    def top_traffic(self, mac: str, since: datetime, limit: int = 15) -> list[tuple[str, int, int]]:
        """(Programm, Bytes ein, Bytes aus) seit ``since``, nach Gesamtmenge sortiert."""
        rows = self._db.execute(
            "SELECT program, SUM(bytes_in) AS i, SUM(bytes_out) AS o FROM agent_traffic "
            "WHERE device_mac = ? AND hour >= ? GROUP BY program "
            "ORDER BY i + o DESC, program LIMIT ?",
            (mac, hour_key(since), limit),
        ).fetchall()
        return [(r["program"], int(r["i"]), int(r["o"])) for r in rows]

    def delete_agent_traffic(self, mac: str) -> None:
        self._db.execute("DELETE FROM agent_connections WHERE device_mac = ?", (mac,))
        self._db.execute("DELETE FROM agent_traffic WHERE device_mac = ?", (mac,))
        self._db.execute("UPDATE agents SET counters = '{}' WHERE device_mac = ?", (mac,))

    def purge_agent_traffic(self, older_than: datetime) -> int:
        n = self._db.execute(
            "DELETE FROM agent_connections WHERE last_seen < ?", (_ts(older_than),)
        ).rowcount
        n += self._db.execute(
            "DELETE FROM agent_traffic WHERE hour < ?", (hour_key(older_than),)
        ).rowcount
        # Vorgemerkte Verbindungen (agent.py). Eine Anweisung: Das Dashboard schreibt hier auch.
        self._db.execute(
            "UPDATE agents SET counters = json_remove(counters, '$.bypass') "
            "WHERE json_extract(counters, '$.bypass.seen') < ?",
            (_ts(older_than),),
        )
        return n

    def upsert_host_item(
        self, mac: str, kind: str, key: str, data: dict[str, str], at: datetime
    ) -> bool:
        """Eintrag vermerken. True, wenn er für dieses Gerät neu ist."""
        payload = json.dumps(data, sort_keys=True, ensure_ascii=False)
        cur = self._db.execute(
            "INSERT INTO host_items (device_mac, kind, key, data, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(device_mac, kind, key) DO NOTHING",
            (mac, kind, key, payload, _ts(at), _ts(at)),
        )
        if cur.rowcount == 1:
            return True
        self._db.execute(
            "UPDATE host_items SET data = ?, last_seen = ? "
            "WHERE device_mac = ? AND kind = ? AND key = ?",
            (payload, _ts(at), mac, kind, key),
        )
        return False

    def set_agent_learned(self, mac: str, learned: dict[str, datetime]) -> None:
        """Arten, deren Bestand gelernt ist – mit Zeitpunkt (Beginn des Lernzeitraums)."""
        payload = json.dumps({k: _ts(v) for k, v in learned.items()}, sort_keys=True)
        self._db.execute("UPDATE agents SET learned = ? WHERE device_mac = ?", (payload, mac))

    def host_items(
        self, mac: str, kind: str | None = None, seen_since: datetime | None = None
    ) -> list[dict[str, object]]:
        sql = "SELECT * FROM host_items WHERE device_mac = ?"
        params: list[str] = [mac]
        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        if seen_since is not None:
            sql += " AND last_seen >= ?"
            params.append(_ts(seen_since))
        sql += " ORDER BY kind, key"
        return [
            {
                "kind": r["kind"],
                "key": r["key"],
                "data": json.loads(r["data"]),
                "first_seen": _dt(r["first_seen"]),
                "last_seen": _dt(r["last_seen"]),
            }
            for r in self._db.execute(sql, params).fetchall()
        ]

    def purge_host_items(self, older_than: datetime) -> int:
        """Nur Einträge löschen, die in einem späteren Bericht fehlten (wirklich weg). Ist ein
        Laptop bloß länger nicht da, bleibt sein Bestand – sonst wäre bei der Rückkehr alles
        "neu" (Alarmflut) oder müsste still neu gelernt werden (Lücke)."""
        return self._db.execute(
            "DELETE FROM host_items WHERE last_seen < ? AND last_seen < COALESCE(("
            "SELECT last_report_at FROM agents a WHERE a.device_mac = host_items.device_mac"
            "), '9999')",
            (_ts(older_than),),
        ).rowcount

    # --- Getrennte Geräte (Firewall) -----------------------------------------------

    def save_block(
        self,
        mac: str,
        ip: str,
        at: datetime,
        incident_id: int | None,
        origin: BlockOrigin = BlockOrigin.LEGACY,
    ) -> None:
        """Sperre vermerken. Ohne Angabe gilt die Herkunft als ungeklärt – die vorsichtige
        Annahme. Besteht die Sperre schon, ändert sich nur die Adresse, nie die Herkunft."""
        self._db.execute(
            "INSERT INTO blocks (device_mac, ip, blocked_at, incident_id, origin) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(device_mac) DO UPDATE SET ip = excluded.ip",
            (mac, ip, _ts(at), incident_id, origin.value),
        )

    def put_block(
        self,
        mac: str,
        ip: str,
        at: datetime,
        incident_id: int | None,
        origin: BlockOrigin,
        state: BlockState,
        other_ip: str | None = None,
        other_origin: BlockOrigin | None = None,
    ) -> None:
        """Vermerk vollständig setzen; ein bestehender Vermerk des Geräts wird ersetzt."""
        self._db.execute(
            "INSERT OR REPLACE INTO blocks (device_mac, ip, blocked_at, incident_id, origin, "
            "state, other_ip, other_origin) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                mac,
                ip,
                _ts(at),
                incident_id,
                origin.value,
                state.value,
                other_ip,
                other_origin.value if other_origin else None,
            ),
        )

    def swap_block(self, old: dict[str, Any], new: dict[str, Any]) -> bool:
        """Vermerk ändern, wenn er noch so aussieht wie ``old``. False: Ein anderer Ablauf
        hat ihn inzwischen geändert oder gelöscht."""
        other_origin = new["other_origin"]
        return (
            self._db.execute(
                "UPDATE blocks SET ip = ?, blocked_at = ?, origin = ?, state = ?, other_ip = ?, "
                "other_origin = ? WHERE device_mac = ? AND ip = ? AND blocked_at = ? "
                "AND state = ? AND other_ip IS ?",
                (
                    new["ip"],
                    _ts(new["blocked_at"]),
                    new["origin"].value,
                    new["state"].value,
                    new["other_ip"],
                    other_origin.value if other_origin else None,
                    old["device_mac"],
                    old["ip"],
                    _ts(old["blocked_at"]),
                    old["state"].value,
                    old["other_ip"],
                ),
            ).rowcount
            == 1
        )

    def confirm_block(self, mac: str, ip: str, at: datetime) -> bool:
        """Unfertigen Vermerk bestätigen. False: Er ist inzwischen weg oder ein anderer."""
        return (
            self._db.execute(
                "UPDATE blocks SET state = ? "
                "WHERE device_mac = ? AND ip = ? AND blocked_at = ? AND state = ?",
                (BlockState.ACTIVE.value, mac, ip, _ts(at), BlockState.PENDING.value),
            ).rowcount
            == 1
        )

    def set_block_origin(self, mac: str, ip: str, at: datetime, origin: BlockOrigin) -> None:
        self._db.execute(
            "UPDATE blocks SET origin = ? WHERE device_mac = ? AND ip = ? AND blocked_at = ?",
            (origin.value, mac, ip, _ts(at)),
        )

    def block(self, mac: str) -> dict[str, object] | None:
        r = self._db.execute("SELECT * FROM blocks WHERE device_mac = ?", (mac,)).fetchone()
        return _block(r) if r else None

    def blocks(self) -> dict[str, dict[str, object]]:
        return {r["device_mac"]: _block(r) for r in self._db.execute("SELECT * FROM blocks")}

    def set_block_state(self, mac: str, state: BlockState) -> None:
        """Zustand einer bestehenden Sperre; ein unfertiger Vermerk bleibt unfertig."""
        self._db.execute(
            "UPDATE blocks SET state = ? WHERE device_mac = ? AND state NOT IN (?, ?)",
            (state.value, mac, BlockState.PENDING.value, BlockState.MOVING.value),
        )

    def delete_block(self, mac: str, ip: str, at: datetime, other_ip: str | None = None) -> bool:
        """Genau diesen Vermerk löschen. False: Er ist inzwischen weg oder ein anderer, oder
        er nennt eine zweite Adresse, die der Aufrufer nicht kennt."""
        return (
            self._db.execute(
                "DELETE FROM blocks WHERE device_mac = ? AND ip = ? AND blocked_at = ? "
                "AND other_ip IS ?",
                (mac, ip, _ts(at), other_ip),
            ).rowcount
            == 1
        )

    # --- Lesepositionen der Datenquellen ------------------------------------------

    def cursor(self, source: str) -> str | None:
        row = self._db.execute(
            "SELECT position FROM cursors WHERE source = ?", (source,)
        ).fetchone()
        return row[0] if row else None

    def set_cursor(self, source: str, position: str) -> None:
        self._db.execute(
            "INSERT INTO cursors (source, position) VALUES (?, ?) "
            "ON CONFLICT(source) DO UPDATE SET position = excluded.position",
            (source, position),
        )


def _device(r: sqlite3.Row) -> Device:
    return Device(
        mac=r["mac"],
        first_seen=_dt(r["first_seen"]),
        last_seen=_dt(r["last_seen"]),
        ip=r["ip"],
        hostname=r["hostname"],
        vendor=r["vendor"],
        name=r["name"],
        trust=TrustLevel(r["trust"]),
        protected=bool(r["protected"]),
        online=None if r["online"] is None else bool(r["online"]),
        notes=r["notes"],
        ip_since=_dt(r["ip_since"]) if r["ip_since"] else None,
    )


def _event(r: sqlite3.Row) -> Event:
    return Event(
        id=r["id"],
        at=_dt(r["at"]),
        kind=EventKind(r["kind"]),
        title=r["title"],
        device_mac=r["device_mac"],
        detail=r["detail"],
        severity=None if r["severity"] is None else Severity(r["severity"]),
        tag=r["tag"],
        subject=r["subject"],
    )


def _incident(r: sqlite3.Row) -> Incident:
    return Incident(
        id=r["id"],
        fingerprint=r["fingerprint"],
        rule=r["rule"],
        severity=Severity(r["severity"]),
        title=r["title"],
        status=IncidentStatus(r["status"]),
        created_at=_dt(r["created_at"]),
        updated_at=_dt(r["updated_at"]),
        device_mac=r["device_mac"],
        details=json.loads(r["details"]),
        occurrences=r["occurrences"],
        note=r["note"],
    )


def _history(r: sqlite3.Row) -> HistoryEntry:
    return HistoryEntry(
        at=_dt(r["at"]),
        incident_id=r["incident_id"],
        rule=r["rule"],
        kind=HistoryKind(r["kind"]),
        status=IncidentStatus(r["status"]),
        manual=bool(r["manual"]),
        ai_verdict=r["ai_verdict"],
    )


def _assessment(r: sqlite3.Row) -> Assessment:
    return Assessment(
        incident_id=r["incident_id"],
        created_at=_dt(r["created_at"]),
        model=r["model"],
        verdict=r["verdict"],
        risk=r["risk"],
        action=r["action"],
        summary=r["summary"],
        reasons=json.loads(r["reasons"]),
    )


def _agent(r: sqlite3.Row) -> dict[str, object]:
    return {
        "device_mac": r["device_mac"],
        "created_at": _dt(r["created_at"]),
        "last_report_at": _dt(r["last_report_at"]) if r["last_report_at"] else None,
        "hostname": r["hostname"],
        "os": r["os"],
        "posture": json.loads(r["posture"]),
        "learned": {k: _dt(v) for k, v in json.loads(r["learned"]).items()},
        "version": r["version"],
    }


def _block(r: sqlite3.Row) -> dict[str, object]:
    return {
        "device_mac": r["device_mac"],
        "ip": r["ip"],
        "blocked_at": _dt(r["blocked_at"]),
        "incident_id": r["incident_id"],
        "origin": BlockOrigin(r["origin"]),
        "state": BlockState(r["state"]),
        "other_ip": r["other_ip"],
        "other_origin": BlockOrigin(r["other_origin"]) if r["other_origin"] else None,
    }
