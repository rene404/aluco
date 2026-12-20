"""Freigabeprüfung: Was darf Aluco mit den Daten eines Geräts tun?

Eine Stelle für alle Fragen dieser Art. Wer Daten eines Geräts erfasst oder verwendet, fragt
``allows`` und prüft die Einstufung nicht selbst. Unbekannt ist die sichere Voreinstellung:
Ein nicht eingestuftes Gerät kann ein Firmengerät sein (zweiter Netzwerkadapter, neue MAC).
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from aluco.i18n import _
from aluco.model import BEHAVIOUR_RULES, Device, TrustLevel, address_confirmed


class Action(StrEnum):
    # Domains je Gerät speichern, je Gerät zählen, alle DNS-Regeln auswerten – und diese
    # Daten anzeigen oder über MCP ausgeben.
    DNS_CAPTURE = "dns_capture"
    # Anfragen nur gegen Bedrohungslisten prüfen (``LIST_RULES``), ohne etwas zu speichern.
    LIST_CHECK = "list_check"
    # Vorfälle des Geräts an die KI geben.
    AI = "ai"
    # Push-Meldung mit Inhalt (Gerätename, Domain).
    PUSH_DETAIL = "push_detail"
    # Laptop-Agent anlegen und Berichte annehmen.
    AGENT = "agent"
    # Von Hand über die Firewall trennen. Schutzliste und Adresse prüft ``disconnect_refusal``.
    DISCONNECT = "disconnect"


_OWN = frozenset({TrustLevel.KNOWN, TrustLevel.IOT})
# Gäste sind fremde Privatgeräte: Listentreffer ja, Surfverhalten nein.
_OWN_AND_GUEST = _OWN | {TrustLevel.GUEST}

_ALLOWED: dict[Action, frozenset[TrustLevel]] = {
    Action.DNS_CAPTURE: _OWN,
    Action.LIST_CHECK: _OWN_AND_GUEST,
    Action.AI: _OWN,
    Action.PUSH_DETAIL: _OWN_AND_GUEST,
    Action.AGENT: frozenset({TrustLevel.KNOWN}),
    Action.DISCONNECT: _OWN_AND_GUEST,
}

# Einstufungen, deren DNS-Daten gespeichert und gezeigt werden (für Abfragen im Store).
DNS_TRUST = _ALLOWED[Action.DNS_CAPTURE]

# DNS-Regeln, die auch ohne gespeicherte Domains auskommen: reine Listentreffer.
LIST_RULES = frozenset({"bad_domain"})

# Für diese Einstufungen wertet Aluco gar kein Verhalten aus. Verhaltens-Vorfälle solcher
# Geräte (aus der Zeit vor der Einstufung oder vor einem Update) bleiben ausgeblendet.
NO_BEHAVIOUR = frozenset(TrustLevel) - _ALLOWED[Action.LIST_CHECK]


# Vorfälle aus Berichten des Laptop-Agenten.
AGENT_RULES = frozenset(r for r in BEHAVIOUR_RULES if r.startswith("agent_"))


def allows(device: Device, action: Action) -> bool:
    """Nur ausdrücklich genannte Einstufungen sind freigegeben, jede neue ist es nicht."""
    return device.trust in _ALLOWED[action]


def may_record(device: Device | None, rule: str) -> bool:
    """Darf ein Vorfall dieser Regel für dieses Gerät gespeichert werden?

    Letzte Prüfung vor dem Speichern, unabhängig davon, wer den Befund liefert: Ein Vorfall zu
    Verhalten nennt Domains oder Programme. Ohne bekanntes Gerät gibt es dafür keine Freigabe.
    """
    if rule not in BEHAVIOUR_RULES:
        return True  # z. B. "Neues Gerät": nur Inventar
    if device is None:
        return False
    if rule in AGENT_RULES:
        return allows(device, Action.AGENT)
    if rule in LIST_RULES:
        return allows(device, Action.LIST_CHECK)
    return allows(device, Action.DNS_CAPTURE)


def disconnect_refusal(store: Any, device: Device, now: datetime) -> str | None:
    """Warum dieses Gerät jetzt nicht getrennt werden darf; None, wenn nichts dagegen spricht.

    Die Sperre gilt einer IP-Adresse. Sie darf nur gesetzt werden, wenn feststeht, wem die
    Adresse gehört, und wenn das Gerät kein geschütztes sein kann. Die Prüfung verweigert
    nur, sie überträgt keine Einstufung von einem Gerät auf ein anderes.
    """
    if not device.can_disconnect:
        return _(
            "{label} ist geschützt (Schutzliste oder Firmengerät) und wird nie getrennt",
            label=device.label,
        )
    if not allows(device, Action.DISCONNECT):
        return _(
            "{label} ist noch nicht eingestuft – erst einstufen, dann trennen",
            label=device.label,
        )
    twin = _protected_namesake(store, device)
    if twin is not None:
        return _(
            "{label} trägt denselben Hostnamen wie das geschützte Gerät {other} – "
            "wird nicht getrennt",
            label=device.label,
            other=twin.label,
        )
    if device.ip:
        former = next((d for d in store.former_holders(device.ip) if not d.can_disconnect), None)
        if former is not None and former.mac != device.mac:
            return _(
                "Die Adresse von {label} gehörte zuletzt dem geschützten Gerät {other} – "
                "wird nicht getrennt",
                label=device.label,
                other=former.label,
            )
        holder = store.device_by_ip(device.ip)
        if not address_confirmed(device, now) or holder is None or holder.mac != device.mac:
            return _(
                "Die Adresse von {label} ist nicht bestätigt (offline oder länger nicht "
                "gesehen) – eine Sperre träfe womöglich ein anderes Gerät",
                label=device.label,
            )
    return None


def _protected_namesake(store: Any, device: Device) -> Device | None:
    """Ein geschütztes Gerät oder Firmengerät mit demselben Hostnamen – z. B. derselbe
    Rechner an einem zweiten Netzwerkadapter."""
    name = (device.hostname or "").strip().lower()
    if not name:
        return None
    for other in store.devices():
        if other.mac == device.mac or other.can_disconnect:
            continue
        if (other.hostname or "").strip().lower() == name:
            return other
    return None
