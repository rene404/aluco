"""Änderungen am Alias laufen nacheinander, auch aus getrennten Prozessen.

Die Firewall ist simuliert: Sie speichert die Konfiguration, erzeugt daraus die Tabellendatei und
ändert die wirksame Tabelle – in getrennten Schritten wie das Original. Nur synthetische Daten.
"""

from __future__ import annotations

import fcntl
import json
import multiprocessing
import os
import random
import signal
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

import aluco.adapters.opnsense as opnsense
from aluco.adapters.base import AdapterError
from aluco.config import Config, FirewallSettings
from aluco.devices import set_trust
from aluco.incidents import IncidentService
from aluco.model import TrustLevel, utcnow
from aluco.quarantine import PENDING_GRACE, disconnect, release, resync
from aluco.runner import build_runner
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B
from tests.test_block_record import Firewall, _incident, _seen

FW = FirewallSettings(url="https://192.0.2.1", key="k", secret="s", ca_file="x", write=True)
UUID = "00000000-0000-0000-0000-000000000001"
SPAWN = multiprocessing.get_context("spawn")
ROUNDS = 8


class Sim:
    """Steht anstelle von ``OPNsenseClient``; der Zustand liegt in Dateien für alle Prozesse."""

    root = Path()
    hook: Callable[[str, str], None] = staticmethod(lambda action, ip: None)

    def __init__(self, *_: Any, **__: Any) -> None:
        pass

    @classmethod
    def read(cls, name: str) -> list[str]:
        file = cls.root / name
        return json.loads(file.read_text()) if file.exists() else []

    @classmethod
    def write(cls, name: str, ips: list[str]) -> None:
        tmp = cls.root / f"{name}.{os.getpid()}.{threading.get_ident()}"
        tmp.write_text(json.dumps(ips))
        tmp.replace(cls.root / name)

    @classmethod
    @contextmanager
    def _own_lock(cls) -> Iterator[None]:
        with open(cls.root / "sim.lock", "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    @classmethod
    def state(cls) -> tuple[set[str], set[str], set[str]]:
        return set(cls.read("config")), set(cls.read("file")), set(cls.read("table"))

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        if "/alias_util/list/" in path:
            return {"rows": [{"ip": ip} for ip in self.read("table")]}
        if "/getAliasUUID/" in path:
            return {"uuid": UUID}
        if "/getItem/" in path:
            return {"alias": {"content": {ip: {"selected": 1} for ip in self.read("config")}}}
        assert method == "POST" and body is not None
        action, ip = path.split("/")[4], body["address"]
        type(self).hook(action, ip)

        def change(ips: list[str]) -> list[str]:
            return [i for i in ips if i != ip] + ([ip] if action == "add" else [])

        with self._own_lock():
            before = self.read("config")
            if (ip in before) != (action == "add"):
                self.write("config", change(before))
                snapshot = self.read("config")
            else:
                snapshot = None
        if snapshot is not None:  # erst danach, ohne Sperre: die Tabellendatei
            time.sleep(random.uniform(0, 0.08))  # noqa: S311
            self.write("file", snapshot)
        with self._own_lock():
            self.write("table", change(self.read("table")))
        return {"status": "done"}


@pytest.fixture
def sim(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> type[Sim]:
    monkeypatch.setattr(Sim, "root", tmp_path)
    monkeypatch.setattr(Sim, "hook", staticmethod(lambda action, ip: None))
    monkeypatch.setattr(opnsense, "OPNsenseClient", Sim)
    return Sim


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    s = Store(tmp_path / "a.db")
    yield s
    s.close()


def _device(store: Store, mac: str = MAC_A, ip: str = IP_A) -> int:
    _seen(store, mac, ip, utcnow())
    set_trust(store, mac, TrustLevel.KNOWN)
    return _incident(store, mac, at=utcnow())


def _config(root: Path, fw: FirewallSettings = FW) -> Config:
    return Config(db_path=root / "a.db", firewall=fw, threat_feeds="off", nrd_feeds="off")


def _blocker(store: Store, root: Path, wait: float = 0.2) -> Any:
    """Genau der Zugang, den der Runner benutzt – nur mit kürzerer Wartezeit."""
    blocker: Any = build_runner(_config(root), store)._blocker
    blocker._lock._wait = wait
    return blocker


@contextmanager
def _held(root: Path) -> Iterator[None]:
    """Ein anderer Ablauf ändert gerade den Alias."""
    with open(root / "firewall.lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


# --- Zwei echte Prozesse --------------------------------------------------------------


def _runner_process(root: Path, incident_id: int, step: Any) -> None:
    """Trennt und gibt frei mit dem Zugang des Runners."""
    Sim.root, opnsense.OPNsenseClient = root, Sim  # type: ignore[misc,assignment]
    store = Store(root / "a.db")
    blocker: Any = build_runner(_config(root), store)._blocker
    for n in range(ROUNDS):
        step.wait()
        if n % 2 == 0:
            disconnect(store, blocker, incident_id)
        else:
            release(store, blocker, MAC_A)
        step.wait()


def _dashboard_process(root: Path, incident_id: int, step: Any) -> None:
    Sim.root, opnsense.OPNsenseClient = root, Sim  # type: ignore[misc,assignment]
    app = create_app(WebConfig(db_path=root / "a.db", password="x" * 12, firewall=FW))
    client = TestClient(app, headers={"Origin": "http://testserver"}, follow_redirects=False)
    client.post("/login", data={"password": "x" * 12})
    for n in range(ROUNDS):
        step.wait()
        if n % 2 == 0:
            data = {"status": "disconnected", "confirm": "ja"}
            r = client.post(f"/incidents/{incident_id}/status", data=data)
        else:
            r = client.post(f"/devices/{MAC_B}/release")
        assert r.status_code == 303, r.text
        step.wait()


def test_dashboard_and_runner_at_the_same_time_keep_all_states_equal(
    store: Store, sim: type[Sim], tmp_path: Path
) -> None:
    ids = _device(store), _device(store, MAC_B, IP_B)
    step = SPAWN.Barrier(3, timeout=40)
    processes = [
        SPAWN.Process(target=target, args=(tmp_path, incident_id, step))
        for target, incident_id in zip((_runner_process, _dashboard_process), ids, strict=True)
    ]
    for p in processes:
        p.start()
    different = []
    try:
        for n in range(ROUNDS):
            for incident_id in ids:
                store._db.execute(
                    "UPDATE incidents SET status = 'new' WHERE id = ?", (incident_id,)
                )
            step.wait()  # beide beginnen
            step.wait()  # beide sind fertig
            expected = {b["ip"] for b in store.blocks().values()}
            assert expected == ({IP_A, IP_B} if n % 2 == 0 else set())
            if any(found != expected for found in sim.state()):
                different.append((n, sim.state()))
                for name in ("config", "file", "table"):
                    sim.write(name, sorted(expected))
    finally:
        for p in processes:
            p.join(20)
            p.kill()
    assert different == [] and [p.exitcode for p in processes] == [0, 0]


def _dies_while_adding(root: Path, incident_id: int, reached: Any) -> None:
    Sim.root, opnsense.OPNsenseClient = root, Sim  # type: ignore[misc,assignment]

    def hang(action: str, ip: str) -> None:
        reached.set()
        time.sleep(60)

    Sim.hook = staticmethod(hang)  # type: ignore[method-assign]
    store = Store(root / "a.db")
    disconnect(store, build_runner(_config(root), store)._blocker, incident_id)


def test_process_that_dies_does_not_keep_the_lock(
    store: Store, sim: type[Sim], tmp_path: Path
) -> None:
    from aluco.filelock import LockBusy

    incident_id, other = _device(store), _device(store, MAC_B, IP_B)
    reached = SPAWN.Event()
    process = SPAWN.Process(target=_dies_while_adding, args=(tmp_path, incident_id, reached))
    process.start()
    try:
        assert reached.wait(20)
        blocker = _blocker(store, tmp_path)
        with pytest.raises(LockBusy):
            disconnect(store, blocker, other)  # der andere Prozess lebt noch
        assert process.pid is not None
        os.kill(process.pid, signal.SIGKILL)
        process.join(20)
    finally:
        process.kill()
    disconnect(store, blocker, other)
    block = store.block(MAC_A)
    assert block is not None and block["state"] == "pending"
    resync(store, blocker, now=utcnow() + PENDING_GRACE)  # räumt den Abbruch auf wie bisher
    assert store.block(MAC_A) is None and sim.state() == ({IP_B}, {IP_B}, {IP_B})


# --- Sperre nicht erhältlich ----------------------------------------------------------


def _snapshot(store: Store) -> Any:
    return store.blocks(), store.incidents(), len(store.events(limit=500))


def test_disconnect_without_the_lock_changes_nothing(
    store: Store, sim: type[Sim], tmp_path: Path
) -> None:
    from aluco.filelock import LockBusy

    incident_id, blocker = _device(store), _blocker(store, tmp_path)
    before = _snapshot(store)
    with _held(tmp_path), pytest.raises(LockBusy, match="nichts geändert"):
        disconnect(store, blocker, incident_id)
    assert _snapshot(store) == before and sim.state() == (set(), set(), set())
    disconnect(store, blocker, incident_id)  # danach sofort möglich
    assert sim.state() == ({IP_A}, {IP_A}, {IP_A})


def test_release_without_the_lock_changes_nothing(
    store: Store, sim: type[Sim], tmp_path: Path
) -> None:
    from aluco.filelock import LockBusy

    incident_id, blocker = _device(store), _blocker(store, tmp_path)
    disconnect(store, blocker, incident_id)
    before = _snapshot(store)
    with _held(tmp_path), pytest.raises(LockBusy):
        release(store, blocker, MAC_A)
    assert _snapshot(store) == before and sim.state() == ({IP_A}, {IP_A}, {IP_A})


def test_dashboard_says_why_it_did_not_disconnect(
    store: Store, sim: type[Sim], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    incident_id = _device(store)
    app = create_app(
        WebConfig(db_path=tmp_path / "a.db", password="x" * 12),
        blocker=_blocker(store, tmp_path),
    )
    client = TestClient(app, headers={"Origin": "http://testserver"})
    client.post("/login", data={"password": "x" * 12})
    data = {"status": "disconnected", "confirm": "ja"}
    with _held(tmp_path):
        r = client.post(f"/incidents/{incident_id}/status", data=data)
    assert r.status_code == 502 and "nichts geändert" in r.text
    assert store.blocks() == {}


def test_lock_file_that_cannot_be_used_is_a_clear_error(
    store: Store, sim: type[Sim], tmp_path: Path
) -> None:
    from aluco.filelock import LockBusy

    incident_id, blocker = _device(store), _blocker(store, tmp_path)
    (tmp_path / "firewall.lock").mkdir()
    with pytest.raises(LockBusy, match=r"firewall\.lock"):
        disconnect(store, blocker, incident_id)
    assert store.blocks() == {} and sim.state() == (set(), set(), set())


def _two_moved(store: Store, blocker: Any) -> dict[str, Any]:
    for mac, ip in ((MAC_A, IP_A), (MAC_B, IP_B)):
        disconnect(store, blocker, _device(store, mac, ip))
    later = utcnow() + timedelta(seconds=1)
    _seen(store, MAC_A, "192.0.2.20", later)
    _seen(store, MAC_B, "192.0.2.21", later)
    return store.blocks()


def test_runner_without_the_lock_waits_once_and_catches_up_later(
    store: Store, sim: type[Sim], tmp_path: Path
) -> None:
    blocker = _blocker(store, tmp_path, wait=0.5)
    before = _two_moved(store, blocker)
    events = len(store.events(limit=500))
    with _held(tmp_path):
        started = time.monotonic()
        result = resync(store, blocker)
        took = time.monotonic() - started
    assert result.failed == 2 and result.moved == result.warnings == []
    assert 0.5 <= took < 0.95  # nicht je Sperre neu warten
    assert store.blocks() == before and len(store.events(limit=500)) == events
    assert len(resync(store, blocker).moved) == 2
    assert sim.state()[0] == sim.state()[1] == sim.state()[2] == {"192.0.2.20", "192.0.2.21"}


def test_runner_checks_again_after_waiting(store: Store, sim: type[Sim], tmp_path: Path) -> None:
    """Während der Abgleich wartet, gibt jemand das Gerät frei: Dann ist nichts nachzuführen."""
    blocker = _blocker(store, tmp_path, wait=5)
    disconnect(store, blocker, _device(store))
    _seen(store, MAC_A, IP_B, utcnow() + timedelta(seconds=1))
    held, waiting = threading.Event(), threading.Event()
    real = blocker.blocked

    def released_meanwhile() -> None:
        s = Store(tmp_path / "a.db")
        with blocker.exclusive():
            held.set()
            waiting.wait(5)
            time.sleep(0.2)
            release(s, blocker, MAC_A)
        s.close()

    def blocked() -> set[str]:
        waiting.set()
        found: set[str] = real()
        return found

    thread = threading.Thread(target=released_meanwhile)
    thread.start()
    assert held.wait(5)
    blocker.blocked = blocked
    result = resync(store, blocker)
    thread.join()
    assert result.moved == result.warnings == [] and result.failed == 0
    assert store.blocks() == {} and sim.state() == (set(), set(), set())


# --- Umfang der Sperre ----------------------------------------------------------------


def test_threads_of_the_dashboard_take_turns(tmp_path: Path) -> None:
    from aluco.filelock import FileLock

    lock, running, most = FileLock(tmp_path / "x.lock", wait=10), [0], [0]

    def work() -> None:
        for _ in range(5):
            with lock.hold(), lock.hold():  # verschachtelt im selben Thread erlaubt
                running[0] += 1
                most[0] = max(most[0], running[0])
                time.sleep(0.005)
                running[0] -= 1

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert most == [1]
    with lock.hold(0):  # nach dem letzten Verlassen wieder frei
        pass


def test_failed_disconnect_is_taken_back_under_the_same_lock(
    store: Store, sim: type[Sim], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Das Zurücknehmen muss nicht noch einmal warten, auch wenn andere schon anstehen."""
    from aluco.filelock import FileLock, LockBusy

    incident_id, blocker = _device(store), _blocker(store, tmp_path)
    taken: list[str] = []

    def hook(action: str, ip: str) -> None:
        with pytest.raises(LockBusy), FileLock(tmp_path / "firewall.lock").hold(0):
            pass
        taken.append(action)

    monkeypatch.setattr(sim, "hook", staticmethod(hook))

    def fails(self: Any, incident: int, *_: Any, **__: Any) -> None:
        raise AdapterError("danach gescheitert")

    monkeypatch.setattr(IncidentService, "transition", fails)
    with pytest.raises(AdapterError):
        disconnect(store, blocker, incident_id)
    assert taken == ["add", "delete"]
    assert store.blocks() == {} and sim.state() == (set(), set(), set())


def test_lock_is_never_awaited_inside_a_transaction(store: Store, tmp_path: Path) -> None:
    from aluco.filelock import FileLock

    lock, seen = FileLock(tmp_path / "x.lock"), []

    class Checked(Firewall):
        @contextmanager
        def exclusive(self, wait: float | None = None) -> Iterator[None]:
            seen.append(store._db.in_transaction)
            with lock.hold(wait):
                yield

    firewall = Checked()
    now = utcnow()
    disconnect(store, firewall, _device(store))
    _seen(store, MAC_A, IP_B, now + timedelta(seconds=1))
    assert resync(store, firewall).moved
    firewall.ips, firewall.saved = set(), {IP_B}
    assert resync(store, firewall).renewed
    release(store, firewall, MAC_A)
    assert len(seen) >= 4 and not any(seen)


def test_read_only_neither_writes_nor_creates_the_lock_file(
    store: Store, sim: type[Sim], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(sim, "hook", staticmethod(lambda action, ip: calls.append(action)))
    disconnect(store, Firewall(), _device(store))
    sim.write("config", [IP_A])  # gespeichert, aber nicht wirksam
    fw = FirewallSettings(url=FW.url, key="k", secret="s", ca_file="x", arp=False)
    runner = build_runner(_config(tmp_path, fw), store)
    runner.run_once()
    assert calls == [] and not (tmp_path / "firewall.lock").exists()
    assert sim.state() == ({IP_A}, set(), set()) and store.block(MAC_A) is not None


def test_every_single_change_takes_the_lock(store: Store, sim: type[Sim], tmp_path: Path) -> None:
    from aluco.filelock import LockBusy

    blocker = _blocker(store, tmp_path)
    with _held(tmp_path):
        for change in (blocker.block, blocker.unblock):
            with pytest.raises(LockBusy):
                change(IP_A)
    assert sim.state() == (set(), set(), set())


def test_lock_file_is_never_followed_through_a_link(tmp_path: Path) -> None:
    from aluco.filelock import FileLock, LockBusy

    (tmp_path / "x.lock").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(LockBusy), FileLock(tmp_path / "x.lock").hold(0):
        pass
    assert not (tmp_path / "elsewhere").exists()
