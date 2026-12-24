from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest

from aluco.store import Store

# Dokumentationsbereiche: MAC 00:00:5e:00:53:xx (RFC 7042), IP 192.0.2.0/24 (RFC 5737).
MAC_A = "00:00:5e:00:53:01"
MAC_B = "00:00:5e:00:53:02"
MAC_RANDOM = "02:00:5e:00:53:03"  # lokal verwaltet (private WLAN-Adresse)
IP_A = "192.0.2.10"
IP_B = "192.0.2.11"

T0 = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)


# Rückbau der jüngsten Migrationen für Migrationstests (neueste zuerst).
UNDO_V14 = (
    "ALTER TABLE devices DROP COLUMN ip_since",  # v15
    "ALTER TABLE blocks DROP COLUMN other_origin",
    "ALTER TABLE blocks DROP COLUMN other_ip",
)
UNDO_V13 = (
    *UNDO_V14,
    "DROP INDEX devices_last_ip",
    "ALTER TABLE devices DROP COLUMN last_ip_at",
    "ALTER TABLE devices DROP COLUMN last_ip",
    "ALTER TABLE blocks DROP COLUMN state",
    "ALTER TABLE blocks DROP COLUMN origin",
)
UNDO_SINCE_V10 = (
    *UNDO_V13,
    "DROP INDEX incidents_ai_pending",  # v12
    "ALTER TABLE incidents DROP COLUMN ai_attempts",
    "ALTER TABLE incidents DROP COLUMN ai",
    "ALTER TABLE agents DROP COLUMN version",  # v11
    "DROP INDEX incidents_notify_pending",  # v10
    "ALTER TABLE incidents DROP COLUMN notified_at",
    "ALTER TABLE incidents DROP COLUMN notify",
)


def undo_since_v10(db: Any) -> None:
    """Schema auf v9 zurückbauen; ``db`` ist eine sqlite3-Verbindung."""
    for statement in UNDO_SINCE_V10:
        db.execute(statement)


@pytest.fixture
def store() -> Iterator[Store]:
    s = Store()
    yield s
    s.close()
