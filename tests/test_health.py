from __future__ import annotations

from datetime import datetime, timedelta

from aluco.health import Problem, check_sources, load_state
from aluco.store import Store
from tests.conftest import T0

LIMIT = timedelta(minutes=30)


class Phone:
    def __init__(self) -> None:
        self.messages: list[tuple[str, str, str]] = []
        self.fail = False

    def send_text(self, title: str, body: str, priority: str = "2") -> None:
        if self.fail:
            raise OSError("ntfy offline")
        self.messages.append((title, body, priority))


def at(minutes: int) -> datetime:
    return T0 + timedelta(minutes=minutes)


def test_auth_error_is_pushed_at_once_and_only_once(store: Store) -> None:
    phone = Phone()
    for m in (0, 5, 10):
        check_sources(store, {"netalertx": Problem.AUTH}, at(m), phone, LIMIT)
    assert len(phone.messages) == 1
    title, _, priority = phone.messages[0]
    assert "netalertx" in title
    assert priority == "4"


def test_outage_is_pushed_after_threshold_once(store: Store) -> None:
    phone = Phone()
    for m in (0, 5, 25):
        check_sources(store, {"adguardhome": Problem.DOWN}, at(m), phone, LIMIT)
    assert phone.messages == []
    check_sources(store, {"adguardhome": Problem.DOWN}, at(30), phone, LIMIT)
    check_sources(store, {"adguardhome": Problem.DOWN}, at(35), phone, LIMIT)
    assert len(phone.messages) == 1
    assert "30" in phone.messages[0][1]


def test_short_outage_stays_quiet_and_recovery_only_after_alert(store: Store) -> None:
    phone = Phone()
    check_sources(store, {"adguardhome": Problem.DOWN}, at(0), phone, LIMIT)
    check_sources(store, {}, at(10), phone, LIMIT)
    assert phone.messages == []
    assert load_state(store) == {}

    check_sources(store, {"adguardhome": Problem.AUTH}, at(20), phone, LIMIT)
    check_sources(store, {}, at(25), phone, LIMIT)
    assert len(phone.messages) == 2
    assert phone.messages[1][2] == "2"  # leise Entwarnung


def test_new_outage_after_recovery_is_pushed_again(store: Store) -> None:
    phone = Phone()
    check_sources(store, {"netalertx": Problem.AUTH}, at(0), phone, LIMIT)
    check_sources(store, {}, at(5), phone, LIMIT)
    check_sources(store, {"netalertx": Problem.AUTH}, at(10), phone, LIMIT)
    assert [m[2] for m in phone.messages] == ["4", "2", "4"]


def test_change_of_kind_counts_as_new_outage(store: Store) -> None:
    phone = Phone()
    check_sources(store, {"netalertx": Problem.DOWN}, at(0), phone, LIMIT)
    check_sources(store, {"netalertx": Problem.AUTH}, at(5), phone, LIMIT)  # sofort
    assert len(phone.messages) == 1


def test_failed_push_is_retried(store: Store) -> None:
    phone = Phone()
    phone.fail = True
    check_sources(store, {"netalertx": Problem.AUTH}, at(0), phone, LIMIT)
    phone.fail = False
    check_sources(store, {"netalertx": Problem.AUTH}, at(5), phone, LIMIT)
    check_sources(store, {"netalertx": Problem.AUTH}, at(10), phone, LIMIT)
    assert len(phone.messages) == 1


def test_incomplete_is_pushed_at_once_without_recovery(store: Store) -> None:
    phone = Phone()
    check_sources(store, {"adguardhome": Problem.INCOMPLETE}, at(0), phone, LIMIT)
    check_sources(store, {}, at(5), phone, LIMIT)
    assert len(phone.messages) == 1
    assert "unvollständig" in phone.messages[0][0]


def test_without_push_service_state_is_kept(store: Store) -> None:
    check_sources(store, {"netalertx": Problem.AUTH}, at(0), None, LIMIT)
    assert load_state(store)["netalertx"]["notified"] is False
