"""Geräte verwalten: Vertrauensstufe, Schutzliste, Name.

Wird ein Gerät als Firmengerät markiert, löscht Aluco alles, was es über dessen
DNS-Verhalten schon gespeichert hat – Firmengeräte werden nur passiv beobachtet.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from aluco.i18n import _
from aluco.model import BEHAVIOUR_RULES, Device, EventKind, TrustLevel, normalize_mac
from aluco.store import Store


class DeviceNotFoundError(LookupError):
    pass


class DeviceBlockedError(ValueError):
    """Ein getrenntes Gerät kann nicht geschützt oder Firmengerät werden (#114)."""


def _refuse_if_blocked(store: Store, device: Device, *, protect: bool, company: bool) -> None:
    """ "Geschützt und getrennt" darf nicht entstehen – erst freigeben.

    Nur der Wechsel wird abgelehnt: ein Altfall, der schon so besteht, bleibt bearbeitbar.
    """
    becomes_protected = protect and not device.protected
    becomes_company = company and not device.is_company
    if (becomes_protected or becomes_company) and store.block(device.mac) is not None:
        raise DeviceBlockedError(
            _(
                "{label} ist getrennt – erst freigeben, dann schützen oder als Firmengerät "
                "einstufen.",
                label=device.label,
            )
        )


@dataclass(frozen=True, slots=True)
class TrustChange:
    device: Device
    previous: TrustLevel
    domains_deleted: int = 0
    incidents_deleted: int = 0


def _get(store: Store, mac: str) -> Device:
    normalized = normalize_mac(mac)
    device = store.device(normalized)
    if device is None:
        raise DeviceNotFoundError(f"Gerät {normalized} ist nicht im Inventar")
    return device


def set_trust(store: Store, mac: str, trust: TrustLevel) -> TrustChange:
    with store.transaction():
        device = _get(store, mac)
        _refuse_if_blocked(store, device, protect=False, company=trust is TrustLevel.COMPANY)
        return _apply_trust(store, device, trust)


def _apply_trust(store: Store, device: Device, trust: TrustLevel) -> TrustChange:
    updated = store.save_device(replace(device, trust=trust))
    domains = incidents = 0
    if trust is TrustLevel.COMPANY:
        domains, incidents = _delete_behaviour(store, device.mac)
        store.delete_agent(device.mac)  # auf Firmengeräten läuft nie ein Agent
    return TrustChange(updated, device.trust, domains, incidents)


def _delete_behaviour(store: Store, mac: str) -> tuple[int, int]:
    """Alles löschen, was Verhalten zeigt. Gibt (Domains, Vorfälle) zurück."""
    domains = store.delete_device_domains(mac)
    store.delete_device_assessments(mac)  # Bewertungen nennen Verhalten
    incidents = store.delete_incidents(mac, BEHAVIOUR_RULES)
    store.delete_device_stats(mac)
    store.delete_agent_data(mac)
    # Vorfall-Ereignisse nennen z. B. angefragte Domains → ebenfalls entfernen.
    store.delete_device_events(mac, frozenset({EventKind.INCIDENT, EventKind.INCIDENT_STATUS}))
    return domains, incidents


def delete_legacy_data(store: Store, mac: str) -> tuple[int, int]:
    """Altdaten eines nicht eingestuften Geräts löschen (gespeichert vor 0.9.0).

    Seit 0.9.0 speichert Aluco für nicht eingestufte Geräte kein Verhalten mehr; was davor
    gesammelt wurde, ist nur ausgeblendet und käme beim Einstufen wieder zum Vorschein.
    Die Einstufung, die Anmeldung eines Agenten und der Vorfall "Neues Gerät" bleiben.
    """
    with store.transaction():
        device = _get(store, mac)
        if device.trust is not TrustLevel.UNKNOWN:
            raise ValueError(
                _("{label} ist schon eingestuft – Altdaten gibt es nur bei nicht eingestuften "
                  "Geräten.", label=device.label)
            )  # fmt: skip
        return _delete_behaviour(store, device.mac)


def update_device(
    store: Store, mac: str, *, name: str, protected: bool, notes: str, trust: TrustLevel
) -> TrustChange:
    """Formular der Geräteseite: alles oder nichts (#114) – erst prüfen, dann speichern."""
    with store.transaction():
        device = _get(store, mac)
        _refuse_if_blocked(store, device, protect=protected, company=trust is TrustLevel.COMPANY)
        device = store.save_device(
            replace(
                device,
                name=name.strip()[:100] or None,
                protected=protected,
                notes=notes.strip()[:2000],
            )
        )
        return _apply_trust(store, device, trust)


def set_protected(store: Store, mac: str, protected: bool) -> Device:
    with store.transaction():
        device = _get(store, mac)
        _refuse_if_blocked(store, device, protect=protected, company=False)
        return store.save_device(replace(device, protected=protected))


def set_name(store: Store, mac: str, name: str | None) -> Device:
    with store.transaction():
        return store.save_device(replace(_get(store, mac), name=(name or "").strip() or None))


def set_notes(store: Store, mac: str, notes: str) -> Device:
    with store.transaction():
        return store.save_device(replace(_get(store, mac), notes=notes.strip()[:2000]))
