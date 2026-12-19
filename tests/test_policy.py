from __future__ import annotations

import pytest

from aluco.model import Device, TrustLevel
from aluco.policy import Action, allows
from tests.conftest import MAC_A, T0

RELEASED = {TrustLevel.KNOWN, TrustLevel.IOT, TrustLevel.GUEST}


@pytest.mark.parametrize("trust", list(TrustLevel), ids=str)
def test_dns_capture_needs_a_released_trust_level(trust: TrustLevel) -> None:
    device = Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=trust)
    assert allows(device, Action.DNS_CAPTURE) is (trust in RELEASED)


def test_a_new_device_is_not_released() -> None:
    """Die Voreinstellung eines Geräts ist "unbekannt" – und damit nicht freigegeben."""
    assert not allows(Device(mac=MAC_A, first_seen=T0, last_seen=T0), Action.DNS_CAPTURE)


def test_every_action_has_a_rule() -> None:
    device = Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=TrustLevel.KNOWN)
    for action in Action:
        allows(device, action)  # KeyError, falls eine Aktion ohne Zeile bleibt
