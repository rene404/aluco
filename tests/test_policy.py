from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pytest

from aluco.model import STALE_AFTER, Device, TrustLevel
from aluco.policy import RELEASED_RULES, Action, allows, disconnect_refusal, may_use
from aluco.store import Store
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0

KNOWN, IOT, GUEST = TrustLevel.KNOWN, TrustLevel.IOT, TrustLevel.GUEST
# Die ganze Tabelle an einer Stelle: Wer hier nicht steht, ist nicht freigegeben.
MATRIX: dict[Action, set[TrustLevel]] = {
    Action.DNS_CAPTURE: {KNOWN, IOT},
    Action.LIST_CHECK: {KNOWN, IOT, GUEST},
    Action.AI: {KNOWN, IOT},
    Action.PUSH_DETAIL: {KNOWN, IOT, GUEST},
    Action.AGENT: {KNOWN},
    Action.DISCONNECT: {KNOWN, IOT, GUEST},
}


@pytest.mark.parametrize("action", list(Action), ids=str)
@pytest.mark.parametrize("trust", list(TrustLevel), ids=str)
def test_release_matrix(action: Action, trust: TrustLevel) -> None:
    device = Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=trust)
    assert allows(device, action) is (trust in MATRIX[action])


# Welche Einstufung welche Vorfälle speichern darf – unabhängig vom Code, der sie erzeugt.
RECORD: dict[str, set[TrustLevel]] = {
    "new_device": set(TrustLevel),
    "bad_domain": {KNOWN, IOT, GUEST},
    "new_domain": {KNOWN, IOT},
    "newly_registered_domain": {KNOWN, IOT},
    "agent_port": {KNOWN},
    "agent_autostart": {KNOWN},
    "agent_login": {KNOWN},
    "agent_posture": {KNOWN},
    "agent_upload": {KNOWN},
    "dns_silent": {KNOWN, IOT},
    "agent_dns_bypass": {KNOWN},
    "agent_silent": {KNOWN},
}


@pytest.mark.parametrize("rule", sorted(RECORD))
@pytest.mark.parametrize("trust", list(TrustLevel), ids=str)
def test_record_matrix(rule: str, trust: TrustLevel) -> None:
    device = Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=trust)
    assert may_use(device, rule) is (trust in RECORD[rule])


def test_record_matrix_covers_every_rule() -> None:
    from aluco.model import RULE_HOLDS_BEHAVIOUR

    assert set(RECORD) == set(RULE_HOLDS_BEHAVIOUR)


def test_behaviour_without_a_known_device_is_never_recorded() -> None:
    assert may_use(None, "bad_domain") is False
    assert may_use(None, "new_device") is True


def test_unclassified_and_company_devices_are_released_for_nothing() -> None:
    for trust in (TrustLevel.UNKNOWN, TrustLevel.COMPANY):
        device = Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=trust)
        assert not any(allows(device, action) for action in Action)
        assert RELEASED_RULES[trust] == frozenset()


def test_a_new_device_is_not_released() -> None:
    """Die Voreinstellung eines Geräts ist "unbekannt" – und damit nicht freigegeben."""
    assert not allows(Device(mac=MAC_A, first_seen=T0, last_seen=T0), Action.DNS_CAPTURE)


def test_every_action_has_a_rule() -> None:
    device = Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=TrustLevel.KNOWN)
    for action in Action:
        allows(device, action)  # KeyError, falls eine Aktion ohne Zeile bleibt


# --- Trennen --------------------------------------------------------------------------


def _device(store: Store, mac: str = MAC_A, ip: str | None = IP_A, **fields: Any) -> Device:
    values: dict[str, Any] = {"trust": TrustLevel.KNOWN, "online": True, **fields}
    return store.save_device(Device(mac=mac, first_seen=T0, last_seen=T0, ip=ip, **values))


def test_disconnect_allowed_for_classified_device_with_confirmed_address(store: Store) -> None:
    assert disconnect_refusal(store, _device(store), T0) is None


@pytest.mark.parametrize("trust", [TrustLevel.UNKNOWN, TrustLevel.COMPANY], ids=str)
def test_disconnect_refused_without_release(store: Store, trust: TrustLevel) -> None:
    assert disconnect_refusal(store, _device(store, trust=trust), T0)


def test_disconnect_refused_for_protected_device(store: Store) -> None:
    refusal = disconnect_refusal(store, _device(store, protected=True), T0)
    assert refusal is not None and "geschützt" in refusal


@pytest.mark.parametrize(
    ("fields", "now"),
    [
        ({"online": False}, T0),
        ({}, T0 + STALE_AFTER + timedelta(minutes=1)),
    ],
    ids=["offline", "lange-nicht-gesehen"],
)
def test_disconnect_refused_when_address_is_not_confirmed(
    store: Store, fields: dict[str, Any], now: datetime
) -> None:
    refusal = disconnect_refusal(store, _device(store, **fields), now)
    assert refusal is not None and "nicht bestätigt" in refusal


def test_disconnect_refused_when_another_device_holds_the_address(store: Store) -> None:
    device = _device(store)
    store.save_device(
        Device(mac=MAC_B, first_seen=T0, last_seen=T0 + timedelta(minutes=1), ip=IP_A)
    )
    refusal = disconnect_refusal(store, device, T0 + timedelta(minutes=1))
    assert refusal is not None and "nicht bestätigt" in refusal


@pytest.mark.parametrize(
    "guarded", [{"trust": TrustLevel.COMPANY}, {"protected": True}], ids=["firma", "schutzliste"]
)
def test_disconnect_refused_for_namesake_of_guarded_device(
    store: Store, guarded: dict[str, Any]
) -> None:
    """Gleicher Hostname wie ein geschütztes Gerät: womöglich derselbe Rechner."""
    _device(store, mac=MAC_B, ip=IP_B, hostname="Work-Laptop", **guarded)
    refusal = disconnect_refusal(store, _device(store, hostname="work-laptop"), T0)
    assert refusal is not None and "denselben Hostnamen" in refusal
    assert store.device(MAC_A).trust is TrustLevel.KNOWN  # type: ignore[union-attr]


def test_same_hostname_of_ordinary_device_does_not_refuse(store: Store) -> None:
    _device(store, mac=MAC_B, ip=IP_B, hostname="tv")
    assert disconnect_refusal(store, _device(store, hostname="tv"), T0) is None


@pytest.mark.parametrize(
    "guarded", [{"trust": TrustLevel.COMPANY}, {"protected": True}], ids=["firma", "schutzliste"]
)
def test_disconnect_refused_on_last_address_of_guarded_device(
    store: Store, guarded: dict[str, Any]
) -> None:
    """Die Sperre gilt der Adresse: Kehrt das geschützte Gerät zurück, träfe sie es."""
    _device(store, mac=MAC_B, ip=IP_A, **guarded)
    store.release_ip(IP_A, MAC_A, T0)  # MAC_A übernimmt die Adresse
    refusal = disconnect_refusal(store, _device(store), T0)
    assert refusal is not None and "gehörte zuletzt" in refusal


def test_last_address_of_ordinary_device_does_not_refuse(store: Store) -> None:
    _device(store, mac=MAC_B, ip=IP_A)
    store.release_ip(IP_A, MAC_A, T0)
    assert disconnect_refusal(store, _device(store), T0) is None
