"""Zeitüberschreitung beim Eintragen: Die Firewall wird vielleicht erst später fertig.

OPNsense speichert eine Adresse zuerst in der Konfiguration und trägt sie dann in die
wirksame Tabelle ein. Hier sind beide Schritte getrennt. Solange der zweite noch kommen kann,
darf kein Vermerk verschwinden. Nur synthetische Daten, die Firewall ist simuliert.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from aluco.adapters.base import AdapterError
from aluco.adapters.opnsense import OPNsense
from aluco.model import IncidentStatus, utcnow
from aluco.quarantine import QuarantineError, disconnect, release, resync
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, IP_B, MAC_A, T0
from tests.test_block_record import MINUTE, _events, _known, _seen, _status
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
    assert resync(store, fw, now=T0 + 2 * MINUTE).moved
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
