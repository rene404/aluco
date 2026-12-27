"""Zeitüberschreitung beim Eintragen: Die Firewall wird vielleicht erst später fertig.

OPNsense speichert eine Adresse zuerst in der Konfiguration und trägt sie dann in die
wirksame Tabelle ein. Hier sind beide Schritte getrennt. Solange der zweite noch kommen kann,
darf kein Vermerk verschwinden. Nur synthetische Daten, die Firewall ist simuliert.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from aluco.adapters.base import AdapterError
from aluco.adapters.opnsense import OPNsense
from aluco.devices import set_trust
from aluco.model import IncidentStatus, TrustLevel, utcnow
from aluco.quarantine import QuarantineError, disconnect, release, resync
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0
from tests.test_block_record import (
    MINUTE,
    Firewall,
    _events,
    _incident,
    _known,
    _raise,
    _seen,
    _status,
    _unfinished,
)
from tests.test_opnsense import OPNsenseSim


class SlowSim(OPNsenseSim):
    """``add`` läuft in eine Zeitüberschreitung und bleibt nach dem Schritt ``stop`` stehen:
    ``nichts`` (noch nichts passiert), ``gespeichert`` oder ``wirksam``. ``finish`` holt den
    Rest nach. Ohne ``stop`` antwortet die Firewall normal."""

    def __init__(self) -> None:
        super().__init__()
        self.stop: str | None = None
        self.waiting: list[tuple[str, str]] = []

    def request(self, method: str, path: str, body: Any = None) -> Any:
        if self.stop is None or "/alias_util/add/" not in path:
            return super().request(method, path, body)
        ip = body["address"]
        self.calls.append((method, path, body))
        if self.stop != "nichts":
            self.config.append(ip)
        if self.stop == "wirksam":
            self.table.add(ip)
        else:
            self.waiting.append((ip, self.stop))
        raise AdapterError("OPNsense nicht erreichbar: Zeitüberschreitung")

    def finish(self) -> None:
        for ip, stop in self.waiting:
            if stop == "nichts":
                self.config.append(ip)
            self.table.add(ip)
        self.waiting.clear()

    @property
    def entries(self) -> set[str]:
        return self.table | set(self.config)


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "a.db"


@pytest.fixture
def store(path: Path) -> Iterator[Store]:
    s = Store(path)
    yield s
    s.close()


def _recorded(store: Store) -> set[Any]:
    return {b[k] for b in store.blocks().values() for k in ("ip", "other_ip") if b[k]}


def _failed_move(store: Store, sim: SlowSim, stop: str, at: Any = T0) -> OPNsense:
    """Gerät ist mit IP_A getrennt, das Nachführen auf IP_B läuft in die Zeitüberschreitung."""
    fw = OPNsense(sim)
    disconnect(store, fw, _known(store), now=T0)
    _seen(store, MAC_A, IP_B, at)
    sim.stop = stop
    resync(store, fw, now=at)
    sim.stop = None
    return fw


# --- Trennen -----------------------------------------------------------------------------


@pytest.mark.parametrize("arrives", [True, False], ids=["wirkt-später", "wirkt-nie"])
@pytest.mark.parametrize("stop", ["nichts", "gespeichert"])
def test_disconnect_keeps_its_record_until_the_entry_can_no_longer_come(
    store: Store, stop: str, arrives: bool
) -> None:
    sim, incident_id = SlowSim(), _known(store)
    sim.stop = stop
    with pytest.raises(AdapterError) as failed:
        disconnect(store, OPNsense(sim), incident_id, now=T0)
    assert IP_A in failed.value.__notes__[0]
    assert sim.config == []  # was schon gespeichert war, ist gleich wieder weg
    if arrives:
        sim.finish()
    assert _recorded(store) == {IP_A}
    resync(store, OPNsense(sim), now=T0 + 2 * MINUTE)
    assert sim.entries == set() and store.block(MAC_A) is None
    assert _status(store, incident_id) is IncidentStatus.NEW


def test_disconnect_that_already_works_is_taken_back_at_once(store: Store) -> None:
    """Ist die Adresse wirksam gesperrt, kommt nichts mehr nach: Niemand muss warten."""
    sim, incident_id = SlowSim(), _known(store)
    sim.stop = "wirksam"
    with pytest.raises(AdapterError) as failed:
        disconnect(store, OPNsense(sim), incident_id, now=T0)
    assert sim.entries == set() and store.block(MAC_A) is None
    assert not hasattr(failed.value, "__notes__")


# --- Nachführen --------------------------------------------------------------------------


@pytest.mark.parametrize("stop", ["nichts", "gespeichert"])
def test_move_keeps_the_new_address_recorded(store: Store, stop: str) -> None:
    sim = SlowSim()
    fw = _failed_move(store, sim, stop)
    sim.finish()
    assert sim.table == {IP_A, IP_B} == _recorded(store)
    resync(store, fw, now=T0 + MINUTE / 2)  # zu früh, um sie abzuschließen
    assert _recorded(store) == {IP_A, IP_B}
    resync(store, fw, now=T0 + 2 * MINUTE)  # räumt auf, führt aber noch nicht wieder nach
    assert sim.entries == {IP_A} == _recorded(store)
    assert resync(store, fw, now=T0 + 5 * MINUTE).moved
    assert sim.entries == {IP_B} == _recorded(store)


# --- Freigeben kurz nach einem unklaren Nachführen ---------------------------------------


@pytest.mark.parametrize("arrives", [True, False], ids=["wirkt-später", "wirkt-nie"])
@pytest.mark.parametrize("stop", ["nichts", "gespeichert"])
def test_release_waits_while_the_new_address_may_still_be_blocked(
    store: Store, stop: str, arrives: bool
) -> None:
    sim = SlowSim()
    fw = _failed_move(store, sim, stop)
    with pytest.raises(QuarantineError, match="erneut"):
        release(store, fw, MAC_A, now=T0 + MINUTE / 2)
    if arrives:
        sim.finish()
    assert sim.table <= _recorded(store) == {IP_A, IP_B}
    assert _events(store, "released") == 0

    release(store, fw, MAC_A, now=T0 + 2 * MINUTE)  # nach einer Minute geht es, ohne Lauf
    assert sim.entries == set() and store.block(MAC_A) is None


def test_release_after_the_next_run_does_not_wait(store: Store) -> None:
    sim = SlowSim()
    fw = _failed_move(store, sim, "nichts")
    resync(store, fw, now=T0 + 2 * MINUTE)
    release(store, fw, MAC_A, now=T0 + 2 * MINUTE)
    assert sim.entries == set() and store.block(MAC_A) is None


def test_release_does_not_wait_when_the_move_was_undone(store: Store) -> None:
    """Die neue Adresse war schon wirksam und ist nachweislich wieder weg."""
    sim = SlowSim()
    fw = _failed_move(store, sim, "wirksam")
    assert sim.entries == {IP_A} == _recorded(store)
    release(store, fw, MAC_A, now=T0)
    assert sim.entries == set() and store.block(MAC_A) is None


def test_dashboard_reports_no_success_while_the_address_may_still_come(
    store: Store, path: Path
) -> None:
    sim = SlowSim()
    fw = _failed_move(store, sim, "nichts", at=utcnow())
    client = TestClient(create_app(WebConfig(db_path=path, password="x" * 12), blocker=fw))
    origin = {"Origin": "http://testserver"}
    client.post("/login", data={"password": "x" * 12}, headers=origin)
    r = client.post(f"/devices/{MAC_A}/release", headers=origin, follow_redirects=False)
    assert r.status_code == 502 and "erneut" in r.text
    assert _recorded(store) == {IP_A, IP_B}
    page = client.get(f"/devices/{MAC_A}?released=1").text
    assert "Gerät wieder freigegeben." not in page and IP_B in page


# --- Der Eintrag wird zwischen zwei Abfragen wirksam -------------------------------------


class Between(OPNsense):
    """Die Firewall wird genau zwischen der ersten und der zweiten Abfrage nach der
    Zeitüberschreitung fertig."""

    def __init__(self, sim: SlowSim) -> None:
        super().__init__(sim)
        self.sim, self.depth = sim, 0

    def _query(self, query: Callable[[], set[str]]) -> set[str]:
        self.depth += 1
        try:
            return query()
        finally:
            self.depth -= 1
            if not self.depth:  # ``listed`` fragt selbst ``blocked`` ab: eine Abfrage
                self.sim.finish()

    def blocked(self) -> set[str]:
        return self._query(super().blocked)

    def listed(self) -> set[str]:
        return self._query(super().listed)


@pytest.mark.parametrize("stop", ["nichts", "gespeichert"])
@pytest.mark.parametrize("action", ["trennen", "nachführen"])
def test_entry_that_takes_effect_between_two_queries_is_recorded(
    store: Store, action: str, stop: str
) -> None:
    sim, incident_id = SlowSim(), _known(store)
    fw = Between(sim)
    if action == "trennen":
        sim.stop = stop
        with pytest.raises(AdapterError):
            disconnect(store, fw, incident_id, now=T0)
    else:
        disconnect(store, fw, incident_id, now=T0)
        _seen(store, MAC_A, IP_B)
        sim.stop = stop
        resync(store, fw, now=T0)
    assert sim.waiting == [] and sim.entries <= _recorded(store)


# --- Nachführen scheitert dauerhaft unklar -----------------------------------------------


def _online(store: Store, at: Any, ip: str = IP_B) -> None:
    _seen(store, MAC_A, ip, at)


@pytest.mark.parametrize("interval", [30, 61, 90, 305])
def test_release_is_possible_while_every_move_fails(store: Store, interval: int) -> None:
    """Auch bei kurzem Laufabstand: höchstens gut eine Minute Warten, dann Zeit zum Klicken."""
    sim = SlowSim()
    fw = _failed_move(store, sim, "nichts")
    sim.stop = "nichts"
    refused: list[bool] = []
    for second in range(1, 3600):
        now = T0 + timedelta(seconds=second)
        if second % interval == 0:
            _online(store, now)
            resync(store, fw, now=now)
        assert sim.table == {IP_A}  # die alte Adresse bleibt durchgehend gesperrt
        block = store.block(MAC_A)
        assert block is not None
        # Dieselbe Bedingung wie in ``release``, ohne die Sperre wirklich aufzuheben.
        waiting = block["state"] == "moving" and now - block["blocked_at"] < 5 * MINUTE  # type: ignore[operator]
        refused.append(waiting)
    longest = max(map(len, "".join("x" if r else " " for r in refused).split()))
    free = min(map(len, "".join(" " if r else "x" for r in refused).split()[:-1]))
    assert longest <= 61 and free >= 170
    adds = sum("/alias_util/add/" in path for _, path, _ in sim.calls)
    assert adds > 3600 / 660  # Aluco versucht das Nachführen trotzdem weiter

    sim.stop = None
    release(store, fw, MAC_A, now=T0 + timedelta(seconds=3600 + 61))
    assert sim.entries == set() and store.block(MAC_A) is None


def test_default_interval_skips_no_run_after_a_failed_move(store: Store) -> None:
    sim = SlowSim()
    fw = _failed_move(store, sim, "nichts")
    _online(store, T0 + 5 * MINUTE)
    assert resync(store, fw, now=T0 + 5 * MINUTE).moved


@pytest.mark.parametrize("company", [False, True], ids=["normal", "firmengerät"])
def test_takeover_is_noticed_while_the_move_pauses(store: Store, company: bool) -> None:
    sim = SlowSim()
    fw = _failed_move(store, sim, "nichts")
    at = T0 + 2 * MINUTE
    _seen(store, MAC_B, IP_A, at)
    if company:
        set_trust(store, MAC_B, TrustLevel.COMPANY)
    result = resync(store, fw, now=at)
    assert len(result.released) == 1 and result.urgent is company
    assert sim.entries == set() and store.block(MAC_A) is None


def test_failed_move_is_reported_once_across_the_pause(store: Store) -> None:
    sim = SlowSim()
    fw = _failed_move(store, sim, "nichts")
    sim.stop = "nichts"
    for minute in range(1, 20):
        _online(store, T0 + minute * MINUTE)
        assert resync(store, fw, now=T0 + minute * MINUTE).warnings == []
    assert _events(store, "follow_failed") == 1


def test_pause_does_not_apply_to_a_new_disconnect(store: Store) -> None:
    sim = SlowSim()
    fw = _failed_move(store, sim, "nichts")
    release(store, fw, MAC_A, now=T0 + 1.5 * MINUTE)
    disconnect(store, fw, _incident(store, MAC_A, "neu"), now=T0 + 2 * MINUTE)
    _seen(store, MAC_A, "192.0.2.99", T0 + 3 * MINUTE)
    assert resync(store, fw, now=T0 + 3 * MINUTE).moved
    assert sim.entries == {"192.0.2.99"}


# --- Freigeben eines unfertigen Vermerks scheitert ----------------------------------------


@pytest.mark.parametrize("after", ["umzug", "trennen"])
def test_failed_release_waits_only_the_short_time(store: Store, after: str) -> None:
    firewall = Firewall()
    if after == "trennen":
        _unfinished(store, firewall)
    else:
        disconnect(store, firewall, _known(store), now=T0)
        _online(store, T0)
        firewall.before_block = _raise(AdapterError("Zeitüberschreitung"))
        resync(store, firewall, now=T0)
    at = T0 + 6 * MINUTE
    recorded = _recorded(store)
    firewall.down = True
    with pytest.raises(AdapterError):
        release(store, firewall, MAC_A, now=at)
    firewall.down = False
    assert _recorded(store) == recorded
    with pytest.raises(QuarantineError, match="erneut"):
        release(store, firewall, MAC_A, now=at + MINUTE / 2)
    release(store, firewall, MAC_A, now=at + 1.1 * MINUTE)
    assert firewall.ips == set() and store.block(MAC_A) is None


def test_release_without_effect_waits_only_the_short_time(store: Store) -> None:
    """Die Firewall antwortet, aber die Adresse steht danach noch im Alias."""
    _unfinished(store, firewall := Firewall())
    firewall.after_unblock = lambda: firewall.ips.add(IP_A)
    at = T0 + 6 * MINUTE
    with pytest.raises(QuarantineError, match="noch im Quarantäne-Alias"):
        release(store, firewall, MAC_A, now=at)
    firewall.after_unblock = lambda: None
    resync(store, firewall, now=at + 1.1 * MINUTE)
    assert firewall.ips == set() and store.block(MAC_A) is None


def test_release_in_progress_still_locks_out_others(store: Store, path: Path) -> None:
    _unfinished(store, firewall := Firewall())
    other, at = Store(path), T0 + 6 * MINUTE
    calls: list[int] = []

    def meanwhile() -> None:
        if calls:
            return
        calls.append(1)
        with pytest.raises(QuarantineError, match="erneut"):
            release(other, firewall, MAC_A, now=at + 2 * MINUTE)
        resync(other, firewall, now=at + 2 * MINUTE)
        assert other.block(MAC_A) is not None

    firewall.before_unblock = meanwhile
    release(store, firewall, MAC_A, now=at)
    other.close()
    assert calls and firewall.calls.count(("unblock", IP_A)) == 1


def test_failed_release_leaves_a_newer_record_alone(store: Store, path: Path) -> None:
    incident_id = _unfinished(store, firewall := Firewall())
    other, at = Store(path), T0 + 6 * MINUTE

    def replaced() -> None:
        """Die Firewall hing so lange, dass ein anderer Ablauf übernommen hat."""
        firewall.before_unblock = lambda: None
        release(other, firewall, MAC_A, now=at + 6 * MINUTE)
        disconnect(other, firewall, incident_id, now=at + 7 * MINUTE)
        raise AdapterError("Zeitüberschreitung")

    firewall.before_unblock = replaced
    with pytest.raises(AdapterError):
        release(store, firewall, MAC_A, now=at)
    block = store.block(MAC_A)
    other.close()
    assert block is not None and block["state"] == "active"
    assert block["blocked_at"] == at + 7 * MINUTE and firewall.ips == {IP_A}
