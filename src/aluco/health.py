"""Gesundheit der Datenquellen aktiv melden (#111).

Ausfälle stehen ohnehin im Dashboard und in der Chronik. Hier geht es um die Push-Meldung,
damit ein Ausfall nicht tagelang unbemerkt bleibt (z. B. ein geänderter API-Token):

- **Anmeldung abgelehnt** (HTTP 401/403): sofort melden.
- **Nicht erreichbar** (Timeout, Verbindungsfehler, 5xx …): erst nach ``threshold``, damit
  kurze Unterbrechungen (Neustart, Update) still bleiben.
- **Daten unvollständig**: die Quelle antwortet, aber ein Teil fehlt (AdGuard-Seitenlimit
  nach langer Pause) – sofort melden.

Je Störung und Quelle höchstens eine Meldung; schlägt der Versand fehl, wird er im nächsten
Lauf wiederholt. Ist eine gemeldete Störung vorbei, kommt eine leise Entwarnung. Der Zustand
liegt als JSON in ``cursors`` – kein Schemawechsel.
"""

from __future__ import annotations

import json
import logging
import urllib.error
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Protocol

from aluco.i18n import _
from aluco.notify import TextSender

log = logging.getLogger(__name__)

HEALTH_CURSOR = "runner:source_health"


class Problem(StrEnum):
    AUTH = "auth"
    DOWN = "down"
    INCOMPLETE = "incomplete"


class CursorStore(Protocol):
    def cursor(self, source: str) -> str | None: ...
    def set_cursor(self, source: str, position: str) -> None: ...


def load_state(store: CursorStore) -> dict[str, dict[str, Any]]:
    try:
        state = json.loads(store.cursor(HEALTH_CURSOR) or "{}")
    except ValueError:
        return {}
    return state if isinstance(state, dict) else {}


def _message(name: str, problem: Problem, minutes: int) -> tuple[str, str, str]:
    """(Titel, Text, ntfy-Priorität) – ohne Fehlerdetails, die Adressen enthalten könnten."""
    if problem is Problem.AUTH:
        return (
            _("Aluco: {name} lehnt die Anmeldung ab", name=name),
            _(
                "Token oder Passwort prüfen. Bis dahin fehlen die Daten dieser Quelle in der "
                "Auswertung."
            ),
            "4",
        )
    if problem is Problem.INCOMPLETE:
        return (
            _("Aluco: Daten von {name} unvollständig", name=name),
            _(
                "Nach einer längeren Pause wurden nur die neuesten Einträge gelesen. Ältere "
                "fehlen in der Auswertung."
            ),
            "3",
        )
    return (
        _("Aluco: {name} nicht erreichbar", name=name),
        _("Seit {n} Min. keine Daten von dieser Quelle.", n=minutes),
        "3",
    )


def check_sources(
    store: CursorStore,
    problems: dict[str, Problem],
    now: datetime,
    sender: TextSender | None,
    threshold: timedelta,
) -> int:
    """Zustand je Quelle fortschreiben und fällige Meldungen senden. Liefert gesendete."""
    state = load_state(store)
    sent = 0
    for name, problem in sorted(problems.items()):
        entry = state.get(name)
        if not entry or entry.get("kind") != problem.value:
            # Neue Störung – oder eine andere Art (z. B. erst nicht erreichbar, dann 403).
            entry = {"kind": problem.value, "since": now.isoformat(), "notified": False}
            state[name] = entry
        if entry["notified"] or sender is None:
            continue
        down_for = now - datetime.fromisoformat(entry["since"])
        if problem is Problem.DOWN and down_for < threshold:
            continue
        title, body, priority = _message(name, problem, int(down_for.total_seconds() // 60))
        if _send(sender, title, body, priority):
            entry["notified"] = True
            sent += 1
    for name in sorted(set(state) - set(problems)):
        entry = state.pop(name)
        # Entwarnung nur, wenn vorher gewarnt wurde; "unvollständig" ist ein einmaliges
        # Ereignis, dafür gibt es keine Entwarnung.
        if entry.get("notified") and entry.get("kind") != Problem.INCOMPLETE and sender:
            _send(
                sender,
                _("Aluco: {name} wieder in Ordnung", name=name),
                _("Die Quelle liefert wieder Daten."),
                "2",
            )
    store.set_cursor(HEALTH_CURSOR, json.dumps(state, sort_keys=True))
    return sent


def _send(sender: TextSender, title: str, body: str, priority: str) -> bool:
    try:
        sender.send_text(title, body, priority)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        log.warning("Meldung zur Datenquelle nicht gesendet: %s", e)
        return False
    return True
