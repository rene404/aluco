"""Ein Laptop ist zu Hause aktiv, aber sein Agent berichtet nicht mehr. Nur synthetische Daten."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from aluco import agent_silence
from aluco.__main__ import main
from aluco.agent import hash_token, process_report
from aluco.config import Config
from aluco.devices import set_trust
from aluco.incidents import IncidentService
from aluco.model import (
    AiState,
    Device,
    DeviceSighting,
    Incident,
    IncidentStatus,
    Severity,
    TrustLevel,
)
from aluco.runner import Runner, build_runner
from aluco.store import Store
from aluco.web.views import explain
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0
from tests.test_runner import Dns, Inbox

LIMIT = timedelta(hours=24)
HOUR = timedelta(hours=1)
NOW = T0 + timedelta(days=3, minutes=20)  # mitten in einer Stunde
IPS = {MAC_A: IP_A, MAC_B: IP_B}
S = IncidentStatus


def _laptop(store: Store, mac: str = MAC_A, **fields: Any) -> None:
    values: dict[str, Any] = {
        "last_seen": NOW, "ip": IPS[mac], "ip_since": T0, "online": True,
        "name": f"Laptop {mac[-1]}", "trust": TrustLevel.KNOWN, **fields,
    }  # fmt: skip
    store.save_device(Device(mac=mac, first_seen=T0, **values))


def _agent(store: Store, mac: str = MAC_A, created: datetime = T0, report: datetime | None = T0):  # type: ignore[no-untyped-def]
    store.add_agent(mac, hash_token(mac), created)
    if report is not None:
        _report(store, report, mac)


def _report(store: Store, at: datetime, mac: str = MAC_A) -> None:
    process_report(store, mac, {}, now=at)


def _dns(store: Store, now: datetime = NOW, mac: str = MAC_A, counts: Any = (30, 30, 30)) -> None:
    """Anfragen je Stunde in den letzten vollen Stunden, die jüngste zuerst."""
    for back, n in enumerate(counts, start=1):
        for i in range(n):
            at = now.replace(minute=0) - back * HOUR + timedelta(seconds=i)
            store.count_query(mac, "example.org", at, False)


def _check(store: Store, now: datetime = NOW, limit: timedelta | None = LIMIT) -> list[Incident]:
    return agent_silence.check(store, now, limit).opened


def _all(store: Store) -> list[Incident]:
    return sorted((i for i in store.incidents() if i.rule == "agent_silent"), key=lambda i: i.id)  # type: ignore[arg-type,return-value]


def _pushes(store: Store) -> list[str | None]:
    return [i.device_mac for i in store.pending_notifications()]


@pytest.fixture
def silent(store: Store) -> Store:
    _laptop(store)
    _agent(store)
    _dns(store)
    return store


# --- Wann gemeldet wird -------------------------------------------------------------------


def test_active_laptop_without_reports_is_one_incident(silent: Store) -> None:
    [incident] = _check(silent)
    assert incident.severity is Severity.MEDIUM and _pushes(silent) == [MAC_A]
    assert incident.title == "Laptop 1: Agent meldet sich seit über 24 Stunden nicht"
    for minutes in (5, 10, 60):
        assert _check(silent, NOW + timedelta(minutes=minutes)) == []
    [same] = _all(silent)
    assert same.occurrences == 1


@pytest.mark.parametrize(
    ("ago", "found"), [(LIMIT - timedelta(minutes=1), 0), (LIMIT, 0), (LIMIT + HOUR, 1)]
)
def test_limit(store: Store, ago: timedelta, found: int) -> None:
    _laptop(store)
    _agent(store, report=NOW - ago)
    _dns(store)
    assert len(_check(store)) == found


def test_new_agent_without_a_first_report(store: Store) -> None:
    _laptop(store)
    _agent(store, created=NOW - HOUR, report=None)
    _dns(store)
    assert _check(store) == []
    _agent(store, created=NOW - LIMIT - HOUR, report=None)
    assert len(_check(store)) == 1


def test_renewed_token_starts_the_time_again(silent: Store) -> None:
    """``add_agent`` erneuert nur das Token, der alte Bericht bleibt stehen."""
    _agent(silent, created=NOW - timedelta(minutes=2), report=None)
    assert _check(silent) == []


@pytest.mark.parametrize(
    "counts", [(), (0, 500, 500), (500, 0, 500), (500, 500), (29, 30, 30), (30, 30, 29)], ids=str
)
def test_without_enough_queries_in_each_hour_the_laptop_may_be_asleep(
    store: Store, counts: tuple[int, ...]
) -> None:
    _laptop(store)
    _agent(store)
    _dns(store, counts=counts)
    assert _check(store) == []


def test_queries_of_the_current_hour_and_of_others_do_not_count(store: Store) -> None:
    _laptop(store)
    _laptop(store, MAC_B)
    _agent(store)
    _dns(store, counts=(30, 30))
    _dns(store, NOW + HOUR, counts=(500,))
    _dns(store, mac=MAC_B)
    assert _check(store) == []


@pytest.mark.parametrize(
    "fields",
    [{"online": False}, {"online": None}, {"last_seen": NOW - timedelta(hours=3)}, {"ip": None}],
    ids=str,
)
def test_only_with_a_confirmed_address(store: Store, fields: dict[str, Any]) -> None:
    _laptop(store)
    _agent(store)  # ein Bericht setzt das Gerät auf online
    _laptop(store, **fields)
    _dns(store)
    assert _check(store) == []


@pytest.mark.parametrize("trust", [t for t in TrustLevel if t is not TrustLevel.KNOWN], ids=str)
def test_only_for_known_devices(silent: Store, trust: TrustLevel) -> None:
    set_trust(silent, MAC_A, trust)
    _dns(silent)
    assert _check(silent) == []


def test_back_after_days_away_there_is_time_for_the_next_report(store: Store) -> None:
    """Drei Tage unterwegs, dann zurück: Der Agent berichtet alle 10 Minuten, geprüft werden
    drei volle Stunden mit Anfragen."""
    _laptop(store)
    _agent(store)
    _dns(store, counts=(100, 100))
    assert _check(store) == []
    _report(store, NOW)
    _dns(store, NOW + 2 * HOUR, counts=(100, 100))
    assert _check(store, NOW + 2 * HOUR) == []


# --- Ende des Vorfalls ---------------------------------------------------------------------


def _status(store: Store) -> list[IncidentStatus]:
    return [i.status for i in _all(store)]


@pytest.mark.parametrize("limit", [LIMIT, None], ids=["an", "abgeschaltet"])
def test_resolved_with_the_next_report(silent: Store, limit: timedelta | None) -> None:
    _check(silent)
    _report(silent, NOW + timedelta(minutes=1))
    result = agent_silence.check(silent, NOW + timedelta(minutes=5), limit)
    assert result.resolved == 1 and _status(silent) == [S.RESOLVED]
    assert silent.history()[-1].manual is False


def test_resolved_when_the_agent_is_removed_or_set_up_again(silent: Store) -> None:
    _check(silent)
    silent.delete_agent(MAC_A)
    assert agent_silence.check(silent, NOW, LIMIT).resolved == 1
    assert _status(silent) == [S.RESOLVED]

    _agent(silent)
    silent._db.execute("DELETE FROM incidents")
    _check(silent)
    _agent(silent, created=NOW + timedelta(minutes=1), report=None)
    assert agent_silence.check(silent, NOW + timedelta(minutes=5), LIMIT).resolved == 1


@pytest.mark.parametrize("status", [S.IGNORED, S.RESOLVED], ids=str)
def test_a_decision_holds_for_this_silence_but_not_for_the_next(
    silent: Store, status: IncidentStatus
) -> None:
    [first] = _check(silent)
    IncidentService(silent).transition(first.id or 0, status, at=NOW)
    later = NOW + 5 * HOUR
    _laptop(silent, last_seen=later)
    _dns(silent, later)
    assert _check(silent, later) == [] and _status(silent) == [status]

    _report(silent, later)
    again = later + timedelta(days=2)
    _laptop(silent, last_seen=again)
    _dns(silent, again)
    assert len(_check(silent, again)) == 1 and _status(silent) == [status, S.NEW]


# --- Mehrere Laptops: wahrscheinlich empfängt Aluco nichts ---------------------------------------


@pytest.fixture
def two(silent: Store) -> Store:
    _laptop(silent, MAC_B)
    _agent(silent, MAC_B, report=T0 + timedelta(minutes=7))
    return silent


def test_two_silent_agents_in_one_run_are_one_message(two: Store) -> None:
    _dns(two, mac=MAC_B)
    opened = _check(two)
    assert {i.device_mac for i in opened} == {MAC_A, MAC_B} and len(_pushes(two)) == 1
    pushed = next(i for i in opened if i.device_mac == _pushes(two)[0])
    assert pushed.title.endswith("seit über 24 Stunden nicht, 1 weiterer ebenso")


def test_laptop_that_is_no_longer_known_is_not_counted(two: Store) -> None:
    # Der zuletzt verstummte wird zuerst gemeldet und zählt die anderen.
    _laptop(two, MAC_A, trust=TrustLevel.IOT)
    _dns(two, mac=MAC_B)
    [incident] = _check(two)
    assert incident.title.endswith("seit über 24 Stunden nicht")


def test_second_agent_in_a_later_run_is_the_same_failure(two: Store) -> None:
    assert len(_check(two)) == 1
    later = NOW + 4 * HOUR
    _laptop(two, MAC_B, last_seen=later)
    _dns(two, later, mac=MAC_B)
    assert [i.device_mac for i in _check(two, later)] == [MAC_B]
    assert _pushes(two) == [MAC_A] and len(_all(two)) == 2


def test_second_agent_is_reported_if_reports_arrived_in_between(two: Store) -> None:
    """Dann funktioniert der Empfang, und das zweite Verstummen hat eine eigene Ursache."""
    _check(two)
    _report(two, NOW + HOUR, MAC_B)
    later = NOW + timedelta(days=2)
    _laptop(two, MAC_B, last_seen=later)
    _dns(two, later, mac=MAC_B)
    _check(two, later)
    assert set(_pushes(two)) == {MAC_A, MAC_B}


def test_second_agent_is_reported_if_the_first_incident_is_closed(two: Store) -> None:
    [first] = _check(two)
    IncidentService(two).transition(first.id or 0, S.IGNORED, at=NOW)
    _dns(two, mac=MAC_B)
    _check(two)
    assert MAC_B in _pushes(two)


MAC_C = "00:00:5e:00:53:03"
IPS[MAC_C] = "192.0.2.12"


def _use(store: Store, now: datetime, *macs: str) -> None:
    """Die Laptops werden benutzt: online, laufend Anfragen."""
    for mac in macs:
        _laptop(store, mac, last_seen=now)
        for back in (1, 2, 3):
            hour = now.replace(minute=0) - back * HOUR
            if hour not in {h for h, _t, _b in store.dns_hourly(hour, mac=mac)}:
                for i in range(30):
                    store.count_query(mac, "example.org", hour + timedelta(seconds=i), False)


def _run(store: Store, start: datetime, hours: int, using: Any, reports: Any = ()) -> None:
    """Stundenlang alle 10 Minuten ein Lauf. ``reports``: Laptop und Minute des ersten Berichts."""
    for minute in range(0, hours * 60, 10):
        now = start + timedelta(minutes=minute)
        for mac, first in reports:
            if minute >= first:
                _report(store, now, mac)
        _use(store, now, *using)
        _check(store, now)


def _both_silent(store: Store) -> None:
    _use(store, NOW, MAC_A, MAC_B)
    assert len(_check(store)) == 2 and len(_pushes(store)) == 1


def _pushed(store: Store) -> set[str | None]:
    pushes = _pushes(store)
    assert len(pushes) == len(set(pushes))
    return set(pushes)


@pytest.mark.parametrize(("back", "still"), [(MAC_A, MAC_B), (MAC_B, MAC_A)], ids=["a", "b"])
def test_laptop_still_silent_after_the_others_are_back_is_pushed(
    two: Store, back: str, still: str
) -> None:
    _both_silent(two)
    for incident in _all(two):
        two.set_ai(incident.id or 0, AiState.SKIPPED)
    _run(two, NOW, 6, (MAC_A, MAC_B), [(back, 0)])
    assert still in _pushed(two)
    [incident] = [i for i in _all(two) if i.device_mac == still and i.status is S.NEW]
    if back == MAC_B:  # A war zurückgehalten und steht jetzt für sich
        assert still in [i.device_mac for i, _n in two.pending_assessments()]
        assert not any("Mehrere Laptops" in fact for fact in explain(incident))


@pytest.mark.parametrize("gap", [10, 50])
@pytest.mark.parametrize("order", [(MAC_A, MAC_B), (MAC_B, MAC_A)], ids=["a-zuerst", "b-zuerst"])
@pytest.mark.parametrize("start", [0, 25, 35], ids=str)
def test_common_failure_is_one_push_even_if_laptops_return_one_by_one(
    two: Store, order: tuple[str, str], gap: int, start: int
) -> None:
    _both_silent(two)
    first, second = order
    _run(two, NOW + timedelta(minutes=start), 8, order, [(first, 0), (second, gap)])
    assert len(_pushed(two)) == 1 and _status(two) == [S.RESOLVED, S.RESOLVED]


def test_common_failure_that_goes_on_stays_one_push(two: Store) -> None:
    _both_silent(two)
    _run(two, NOW, 30, (MAC_A, MAC_B))
    assert len(_pushed(two)) == 1


def test_laptop_asleep_since_the_failure_is_not_pushed_later(two: Store) -> None:
    """Zugeklappt kann er nicht berichten. Erst wieder benutzt zeigt sich, ob er stumm bleibt."""
    _both_silent(two)
    pushed = _pushed(two)
    back = next(m for m in (MAC_A, MAC_B) if m in pushed)
    asleep = MAC_A if back == MAC_B else MAC_B
    _run(two, NOW, 24, (back,), [(back, 0)])
    assert _pushed(two) == pushed
    _run(two, NOW + 24 * HOUR, 5, (MAC_A, MAC_B), [(back, 0)])
    assert asleep in _pushed(two)


def test_reports_of_a_third_laptop_show_that_the_others_are_really_silent(two: Store) -> None:
    _laptop(two, MAC_C)
    _agent(two, MAC_C, report=T0)
    _both_silent(two)
    _run(two, NOW, 6, (MAC_A, MAC_B), [(MAC_C, 0)])
    assert _pushed(two) == {MAC_A, MAC_B}


@pytest.mark.parametrize("how", ["entfernt", "ignoriert"])
def test_held_back_laptop_is_pushed_if_nobody_stands_for_it(two: Store, how: str) -> None:
    _both_silent(two)
    [first] = [i for i in _all(two) if i.device_mac in _pushed(two)]
    if how == "entfernt":
        two.delete_agent(first.device_mac or "")
    else:
        IncidentService(two).transition(first.id or 0, S.IGNORED, at=NOW)
    _run(two, NOW, 6, (MAC_A, MAC_B))
    assert _pushed(two) == {MAC_A, MAC_B}


def test_after_closing_one_only_the_next_stands_for_the_rest(two: Store) -> None:
    _laptop(two, MAC_C)
    _agent(two, MAC_C, report=T0 + timedelta(minutes=3))
    everyone = (MAC_A, MAC_B, MAC_C)
    _use(two, NOW, *everyone)
    [first] = [i for i in _check(two) if i.device_mac in _pushed(two)]
    IncidentService(two).transition(first.id or 0, S.IGNORED, at=NOW)
    _run(two, NOW, 12, everyone)
    assert len(_pushed(two)) == 2


def test_waiting_starts_again_after_another_incident_stood_for_the_laptop(two: Store) -> None:
    """Erst ignoriert, dann steht der zweite für den dritten: Dessen Frist zählt ab neuem."""
    _laptop(two, MAC_C)
    _agent(two, MAC_C, report=T0 + timedelta(minutes=3))
    everyone = (MAC_A, MAC_B, MAC_C)
    _use(two, NOW, *everyone)
    [first] = [i for i in _check(two) if i.device_mac in _pushed(two)]
    IncidentService(two).transition(first.id or 0, S.IGNORED, at=NOW)
    _run(two, NOW, 6, everyone)
    pushed = _pushed(two)
    [second] = pushed - {first.device_mac}
    [third] = set(everyone) - pushed

    back = NOW + 6 * HOUR
    _run(two, back, 6, everyone, [(second, 0), (first.device_mac, 0), (third, 10)])
    assert _pushed(two) == pushed


def test_laptop_really_silent_is_still_pushed_after_waiting_again(two: Store) -> None:
    _laptop(two, MAC_C)
    _agent(two, MAC_C, report=T0 + timedelta(minutes=3))
    everyone = (MAC_A, MAC_B, MAC_C)
    _use(two, NOW, *everyone)
    [first] = [i for i in _check(two) if i.device_mac in _pushed(two)]
    IncidentService(two).transition(first.id or 0, S.IGNORED, at=NOW)
    _run(two, NOW, 6, everyone)
    [second] = _pushed(two) - {first.device_mac}
    _run(two, NOW + 6 * HOUR, 6, everyone, [(second, 0)])
    assert _pushed(two) == set(everyone)


def test_switched_off_nothing_new_is_pushed_and_open_incidents_stay(two: Store) -> None:
    """Der zurückgehaltene Vorfall würde sonst nach dem Ignorieren des ersten nachgemeldet."""
    _both_silent(two)
    pushed = _pushed(two)
    [first] = [i for i in _all(two) if i.device_mac in pushed]
    IncidentService(two).transition(first.id or 0, S.IGNORED, at=NOW)
    for hours in range(1, 7):
        now = NOW + hours * HOUR
        _use(two, now, MAC_A, MAC_B)
        assert _check(two, now, None) == []
    assert _pushed(two) == pushed and sorted(_status(two)) == [S.IGNORED, S.NEW]


def test_held_back_laptop_already_looked_at_is_not_pushed(two: Store) -> None:
    _both_silent(two)
    [held] = [i for i in _all(two) if i.device_mac not in _pushed(two)]
    IncidentService(two).transition(held.id or 0, S.INVESTIGATING, at=NOW)
    before = _pushed(two)
    _run(two, NOW, 6, (MAC_A, MAC_B))
    [first] = [i for i in _all(two) if i.device_mac in before]
    _run(two, NOW + 6 * HOUR, 6, (MAC_A, MAC_B), [(first.device_mac, 0)])
    assert held.device_mac not in _pushed(two)


def test_laptop_silent_long_before_the_other_is_its_own_case(store: Store) -> None:
    for mac, days in ((MAC_A, 1), (MAC_B, 9)):
        _laptop(store, mac)
        _agent(
            store, mac, created=NOW - timedelta(days=30), report=NOW - timedelta(days=days, hours=1)
        )
    _use(store, NOW, MAC_A)
    assert len(_check(store)) == 1
    later = NOW + 4 * HOUR
    _use(store, later, MAC_A, MAC_B)
    [incident] = _check(store, later)
    assert incident.device_mac == MAC_B and _pushed(store) == {MAC_A, MAC_B}
    assert not any("Mehrere Laptops" in fact for fact in explain(incident))


@pytest.mark.parametrize(("apart", "pushes"), [(59, 1), (61, 2)])
def test_same_failure_means_at_most_one_hour_apart(store: Store, apart: int, pushes: int) -> None:
    for mac, minutes in ((MAC_A, 0), (MAC_B, apart)):
        _laptop(store, mac)
        _agent(store, mac, report=T0 + timedelta(minutes=minutes))
    _use(store, NOW, MAC_A, MAC_B)
    opened = _check(store)
    assert len(opened) == 2 and len(_pushed(store)) == pushes
    assert any("ebenso" in i.title for i in opened) == (pushes == 1)


def test_three_silent_laptops(two: Store) -> None:
    _laptop(two, MAC_C)
    _agent(two, MAC_C, report=T0 + timedelta(minutes=3))
    _use(two, NOW, MAC_A, MAC_B, MAC_C)
    opened = _check(two)
    [pushed] = [i for i in opened if i.device_mac in _pushed(two)]
    # Der zuletzt verstummte steht für alle.
    assert pushed.device_mac == MAC_B and pushed.title.endswith(", 2 weitere ebenso")


# --- Runner, Texte, Kommandozeile -----------------------------------------------------------------


class Net:
    name = "netalertx"

    def __init__(self, at: datetime) -> None:
        self.at = at

    def fetch_sightings(self) -> list[DeviceSighting]:
        return [DeviceSighting(mac=MAC_A, at=self.at, ip=IP_A, online=True)]


def test_runner_reports_and_pushes_once(silent: Store) -> None:
    inbox = Inbox()
    runner = Runner(silent, [Net(NOW)], [Dns()], notifier=inbox, agent_silent_after=LIMIT)
    summary = runner.run_once(now=NOW)
    assert [i.rule for i in summary.result.alerts] == ["agent_silent"]
    runner.run_once(now=NOW + timedelta(minutes=5))
    assert [i.rule for i in inbox.sent] == ["agent_silent"]
    [incident] = _all(silent)
    assert any(e.title == incident.title for e in silent.events(device_mac=MAC_A))


def test_runner_switched_off_still_resolves(silent: Store) -> None:
    _check(silent)
    runner = Runner(silent, [Net(NOW)], [Dns()])
    runner.run_once(now=NOW)
    assert _status(silent) == [S.NEW]
    _report(silent, NOW + timedelta(minutes=1))
    runner.run_once(now=NOW + timedelta(minutes=5))
    assert _status(silent) == [S.RESOLVED]


@pytest.mark.parametrize(
    ("hours", "rules"),
    [(None, []), ("", []), ("0", []), ("24", ["agent_silent"])],
    ids=["standard", "leer", "aus", "24"],
)
def test_setting_reaches_the_runner(
    silent: Store, tmp_path: Path, hours: str | None, rules: list[str]
) -> None:
    """Ohne Angabe ist der Alarm aus. ``0`` heißt aus, nicht "sofort"."""
    env = {
        "ADGUARD_URL": "http://192.0.2.5", "ADGUARD_USER": "aluco", "ADGUARD_PASSWORD": "pw",
        "ALUCO_DB_PATH": str(tmp_path / "aluco.db"),
        "ALUCO_THREAT_FEEDS": "off", "ALUCO_NRD_FEEDS": "off",  # nichts herunterladen
    }  # fmt: skip
    if hours is not None:
        env["ALUCO_AGENT_SILENT_HOURS"] = hours
    runner = build_runner(Config.from_env(env), silent)
    runner._device_sources, runner._dns_sources = [Net(NOW)], [Dns()]
    summary = runner.run_once(now=NOW)
    assert [i.rule for i in summary.result.alerts] == rules
    assert [i.rule for i in _all(silent)] == rules


def test_explanation_names_harmless_causes(silent: Store) -> None:
    [incident] = _check(silent)
    text = " ".join(explain(incident))
    for cause in ("Dashboard", "Zertifikat", "Adresse des Servers"):
        assert cause in text


def test_cli_remove_then_next_run_resolves(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "a.db"
    monkeypatch.setenv("ALUCO_DB_PATH", str(path))
    store = Store(path)
    _laptop(store)
    _agent(store)
    _dns(store)
    _check(store)
    assert main(["agent", "remove", MAC_A]) == 0
    Runner(store, [], []).run_once(now=NOW)
    assert _status(store) == [S.RESOLVED]
    store.close()
