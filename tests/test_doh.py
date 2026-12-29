"""#82 Teil 2: Laptop löst Namen an AdGuard vorbei auf."""

from __future__ import annotations

import ipaddress
from dataclasses import replace
from datetime import timedelta
from typing import Any

import pytest

from aluco.agent import process_report
from aluco.config import ConfigError, agent_settings_from_env
from aluco.doh import bypass_kind
from aluco.incidents import IncidentService
from aluco.model import IncidentStatus
from aluco.store import Store
from tests.conftest import IP_A, MAC_A, T0
from tests.test_agent import laptop, report  # noqa: F401 – Fixture
from tests.test_agent_traffic import ON, conn


@pytest.mark.parametrize(
    ("remote", "port", "proto", "kind"),
    [
        ("185.0.0.53", 853, "tcp", "DoT"),
        ("185.0.0.53", 853, "udp", "DoQ"),
        ("1.1.1.1", 443, "tcp", "DoH"),
        ("2620:fe::fe", 443, "tcp", "DoH"),
        ("8.8.8.8", 53, "udp", "DNS"),
        ("8.8.8.8", 80, "tcp", None),  # kein DNS-Port
        ("198.51.100.7", 443, "tcp", None),  # gewöhnliches HTTPS
        ("192.168.1.2", 53, "udp", None),  # Heimnetz: dort steht AdGuard
        ("100.100.100.100", 53, "udp", None),  # Tailnet (100.64/10)
        ("fe80::1%en0", 853, "tcp", None),
        ("kein-ip", 853, "tcp", None),
    ],
)
def test_bypass_kind(remote: str, port: int, proto: str, kind: str | None) -> None:
    assert bypass_kind(remote, port, proto) == kind


def test_extra_resolvers() -> None:
    extra = (ipaddress.ip_network("45.90.28.0/24"),)
    assert bypass_kind("45.90.28.9", 443, "tcp") is None
    assert bypass_kind("45.90.28.9", 443, "tcp", extra) == "DoH"


def test_extra_setting() -> None:
    s = agent_settings_from_env({"ALUCO_AGENT_DOH_EXTRA": "45.90.28.0/24, 2a07:a8c0::/29"})
    assert [str(n) for n in s.doh_extra] == ["45.90.28.0/24", "2a07:a8c0::/29"]
    with pytest.raises(ConfigError, match="ALUCO_AGENT_DOH_EXTRA"):
        agent_settings_from_env({"ALUCO_AGENT_DOH_EXTRA": "nextdns"})


def _run(store: Store, at: Any, *rows: dict[str, str], source: str | None = IP_A) -> Any:
    """Bericht von der Heimadresse des Laptops, wenn nicht anders angegeben."""
    device = store.device(MAC_A)
    assert device is not None
    store.save_device(replace(device, ip=IP_A))
    rep = report(connections=list(rows))
    return process_report(store, MAC_A, rep, now=at, settings=ON, source=source)


def _bypass(store: Store) -> list[Any]:
    return [i for i in store.incidents() if i.rule == "agent_dns_bypass"]


def test_bypass_at_home_becomes_one_incident_per_program_and_kind(laptop: Store) -> None:  # noqa: F811
    firefox = conn("firefox", "1.1.1.1", "443")
    result = _run(
        laptop, T0, firefox, conn("firefox", "1.0.0.1", "443"), conn("curl", "198.51.100.7", "443")
    )
    [incident] = _bypass(laptop)
    assert incident.title == "Laptop: firefox umgeht AdGuard (DoH zu 1.0.0.1)"
    assert incident.details["kind"] == "DoH" and result.incidents == 1
    assert incident.occurrences == 2  # zwei Ziele im selben Bericht

    _run(laptop, T0 + timedelta(minutes=10), firefox)  # dieselbe Verbindung besteht weiter
    [again] = _bypass(laptop)
    assert again.occurrences == 2

    _run(laptop, T0 + timedelta(minutes=20), conn("firefox", "185.0.0.53", "853"))
    assert sorted(i.details["kind"] for i in _bypass(laptop)) == ["DoH", "DoT"]


def test_ignored_bypass_stays_ignored_and_resolved_reopens_on_new_target(laptop: Store) -> None:  # noqa: F811
    _run(laptop, T0, conn("firefox", "1.1.1.1", "443"))
    [incident] = _bypass(laptop)
    assert incident.id is not None
    service = IncidentService(laptop)
    service.transition(incident.id, IncidentStatus.IGNORED, at=T0)
    _run(laptop, T0 + timedelta(minutes=10), conn("firefox", "1.1.1.1", "443"))
    assert _bypass(laptop)[0].status is IncidentStatus.IGNORED

    service.transition(incident.id, IncidentStatus.NEW, at=T0)
    service.transition(incident.id, IncidentStatus.RESOLVED, at=T0)
    _run(laptop, T0 + timedelta(minutes=20), conn("firefox", "1.1.1.1", "443"))
    assert _bypass(laptop)[0].status is IncidentStatus.RESOLVED  # nichts Neues
    _run(laptop, T0 + timedelta(minutes=30), conn("firefox", "1.0.0.1", "443"))
    assert _bypass(laptop)[0].status is IncidentStatus.NEW  # neues Ziel: wieder offen


def test_away_from_home_is_not_a_bypass(laptop: Store) -> None:  # noqa: F811
    """Unterwegs (nicht im Heimnetz gesehen) ist ein anderer DNS-Server normal."""
    device = laptop.device(MAC_A)
    assert device is not None
    laptop.save_device(replace(device, last_seen=T0 - timedelta(days=1)))
    _run(
        laptop, T0, conn("firefox", "1.1.1.1", "443"), conn("x", "8.8.8.8", "53", "17"), source=None
    )
    assert _bypass(laptop) == []


def test_without_traffic_setting_nothing_is_checked(laptop: Store) -> None:  # noqa: F811
    from aluco.config import AgentSettings

    process_report(
        laptop, MAC_A, report(connections=[conn("firefox", "1.1.1.1", "443")]), now=T0,
        settings=AgentSettings(learn_hours=0),
    )  # fmt: skip
    assert _bypass(laptop) == []
