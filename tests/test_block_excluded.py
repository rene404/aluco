"""Sperren in ausgenommenen Netzen (``ALUCO_EXCLUDE_NETS``).

Aluco verwirft Sichtungen aus diesen Netzen. Nur für gesperrte Adressen schaut der Runner kurz
hin, wer damit online ist, und speichert davon nichts. So bleibt eine Sperre nie unbemerkt auf
einem fremden Gerät. Nur synthetische Daten, die Firewall ist simuliert.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from starlette.testclient import TestClient

import aluco.quarantine as quarantine
from aluco.adapters.base import AdapterError
from aluco.config import ConfigError, in_networks, parse_networks
from aluco.devices import set_trust
from aluco.incidents import TransitionError
from aluco.model import BlockOrigin, BlockState, DeviceSighting, DnsQuery, TrustLevel, utcnow
from aluco.quarantine import disconnect, release, resync
from aluco.runner import Runner
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0
from tests.test_block_record import MINUTE, Crash, Firewall, _events, _incident, _known, _seen

NETS = parse_networks("198.51.100.0/24")
WORK = "198.51.100.20"
OTHER_WORK = "198.51.100.21"
STRANGER = "00:00:5e:00:53:7e"  # Gerät im ausgenommenen Netz, Aluco unbekannt
LATER = T0 + 3 * timedelta(hours=1)

Seen = tuple[str, str | None, bool | None]


class Source:
    name = "netalertx"

    def __init__(self, at: datetime, *seen: Seen, down: bool = False) -> None:
        self.at, self.seen, self.down = at, seen, down

    def fetch_sightings(self) -> list[DeviceSighting]:
        if self.down:
            raise AdapterError("weg")
        return [DeviceSighting(mac=m, at=self.at, ip=ip, online=on) for m, ip, on in self.seen]


class Push:
    """Zählt Meldungen mit ihrer Dringlichkeit."""

    def __init__(self) -> None:
        self.sent: list[str] = []

    def send_text(self, title: str, message: str, priority: str = "3") -> None:
        assert STRANGER not in title + message
        self.sent.append(priority)

    def __getattr__(self, name: str) -> object:
        raise AttributeError(name)


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "a.db"


@pytest.fixture
def store(path: Path) -> Iterator[Store]:
    with contextlib.closing(Store(path)) as s:
        yield s


@pytest.fixture
def push(monkeypatch: pytest.MonkeyPatch) -> Push:
    found = Push()
    monkeypatch.setattr(Runner, "_source_sender", lambda _self: found)
    return found


def _run(store: Store, firewall: Firewall, at: datetime, *seen: Seen, down: bool = False) -> None:
    source = Source(at, (MAC_B, IP_B, True), *seen, down=down)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(quarantine, "utcnow", lambda: at)  # der Abgleich nimmt die echte Zeit
        Runner(store, [source], [], blocker=firewall, exclude_nets=NETS).run_once(now=at)


def _blocked(store: Store, origin: BlockOrigin = BlockOrigin.ALUCO) -> Firewall:
    """MAC_A ist in WORK getrennt; danach wird das Netz ausgenommen."""
    _seen(store, MAC_B, IP_B)
    incident_id = _known(store, MAC_A, WORK)
    firewall = Firewall(*([WORK] if origin is not BlockOrigin.ALUCO else []))
    disconnect(store, firewall, incident_id, now=T0)
    firewall.calls.clear()
    return firewall


def _state(store: Store) -> BlockState | None:
    block = store.block(MAC_A)
    return None if block is None else BlockState(str(block["state"]))


# --- Wer ist mit der gesperrten Adresse online? ------------------------------------------


def test_block_in_later_excluded_net_is_lifted_after_a_takeover(
    store: Store, push: Push, caplog: pytest.LogCaptureFixture
) -> None:
    """Angriffstest aus dem Review, ins Soll gekehrt."""
    firewall = _blocked(store)
    with caplog.at_level("DEBUG"):
        _run(store, firewall, LATER, (STRANGER, WORK, True))
    assert firewall.ips == set() and store.block(MAC_A) is None
    assert _events(store, "block_released") == 1 and push.sent == ["5"]
    # Vom fremden Gerät bleibt nichts zurück.
    assert STRANGER not in caplog.text
    assert STRANGER not in "\n".join(store._db.iterdump()).lower()
    _run(store, firewall, LATER + MINUTE, (STRANGER, WORK, True))
    assert push.sent == ["5"]


STAYS: dict[str, tuple[Seen, ...]] = {
    "beide": ((STRANGER, WORK, True), (MAC_A, WORK, True)),
    "nur-das-getrennte": ((MAC_A, WORK, True),),
    "niemand": (),
    "nur-offline": ((STRANGER, WORK, False),),
    "ohne-angabe": ((STRANGER, WORK, None),),
    "andere-adresse": ((STRANGER, OTHER_WORK, True),),
}


@pytest.mark.parametrize("origin", [BlockOrigin.ALUCO, BlockOrigin.PREEXISTING], ids=str)
@pytest.mark.parametrize("who", STAYS)
def test_block_stays_without_proof_and_is_reported_once(
    store: Store, push: Push, who: str, origin: BlockOrigin
) -> None:
    firewall = _blocked(store, origin)
    # Auch wenn sich die Lage zwischen den Läufen ändert: eine Meldung.
    for n, case in enumerate([who, *STAYS, who]):
        _run(store, firewall, LATER + n * MINUTE, *STAYS[case])
    assert firewall.ips == {WORK} and firewall.calls == []
    assert _state(store) is BlockState.ACTIVE
    assert _events(store, "block_excluded") == 1 and push.sent == ["3"]


def test_missing_source_is_no_proof(store: Store, push: Push) -> None:
    firewall = _blocked(store)
    _run(store, firewall, LATER, (STRANGER, WORK, True), down=True)
    assert firewall.ips == {WORK} and _state(store) is BlockState.ACTIVE


def test_foreign_entry_is_a_lasting_conflict(store: Store, push: Push) -> None:
    """Das fremde Gerät kommt und geht jeden Tag: eine dringende Meldung, kein Flattern."""
    firewall = _blocked(store, BlockOrigin.PREEXISTING)
    for n in range(6):
        seen: tuple[Seen, ...] = () if n % 2 else ((STRANGER, WORK, True),)
        _run(store, firewall, LATER + n * timedelta(days=1) / 2, *seen)
        assert _state(store) is BlockState.CONFLICT, n
    assert firewall.ips == {WORK} and firewall.calls == []
    assert _events(store, "block_conflict") == 1 and push.sent == ["5"]
    # Erst wenn das getrennte Gerät allein mit der Adresse online ist, ist der Konflikt vorbei.
    _run(store, firewall, LATER + timedelta(days=4), (MAC_A, WORK, True))
    assert _state(store) is BlockState.ACTIVE


def test_failed_lifting_is_retried_even_when_nobody_is_seen(store: Store, push: Push) -> None:
    firewall = _blocked(store)

    def broken() -> None:
        raise AdapterError("Zeitüberschreitung")

    firewall.before_unblock = broken
    _run(store, firewall, LATER, (STRANGER, WORK, True))
    assert _state(store) is BlockState.RELEASE_FAILED and firewall.ips == {WORK}
    _run(store, firewall, LATER + 6 * MINUTE)
    assert push.sent == ["5"]  # gemeldet und noch nicht erledigt
    firewall.before_unblock = lambda: None
    _run(store, firewall, LATER + 12 * MINUTE)
    assert firewall.ips == set() and store.block(MAC_A) is None


def test_mapped_address_counts_as_the_ipv4_address(store: Store, push: Push) -> None:
    firewall = _blocked(store)
    _run(store, firewall, LATER, (STRANGER, f"::ffff:{WORK}", True))
    assert firewall.ips == set() and store.block(MAC_A) is None
    assert store.device(STRANGER) is None


def test_mapped_queries_are_dropped(store: Store) -> None:
    _seen(store, MAC_B, IP_B)

    class Dns:
        name = "adguard"
        incomplete = False

        def fetch_queries(self, _since: datetime | None) -> list[DnsQuery]:
            return [DnsQuery(client_ip=f"::ffff:{WORK}", domain="intranet.example", at=T0)]

    source = Source(T0, (MAC_B, IP_B, True))
    summary = Runner(store, [source], [Dns()], exclude_nets=NETS).run_once(now=T0)
    assert summary.result.queries_seen == 0


# --- Umzug ------------------------------------------------------------------------------


def test_block_follows_out_of_an_excluded_net(store: Store, push: Push) -> None:
    firewall = _blocked(store)
    _run(store, firewall, LATER, (MAC_A, IP_A, True))
    assert firewall.ips == {IP_A} and push.sent == []


def test_block_does_not_follow_into_an_excluded_net(store: Store, push: Push) -> None:
    """Die letzte Sichtung im Netz stammt noch aus der Zeit vor der Ausnahme."""
    _seen(store, MAC_B, IP_B)
    incident_id = _known(store, MAC_A, IP_A)
    firewall = Firewall()
    disconnect(store, firewall, incident_id, now=T0)
    _seen(store, MAC_A, WORK, T0 + MINUTE)
    for n in (2, 3):
        _run(store, firewall, T0 + n * MINUTE)
    assert firewall.ips == {IP_A} and _events(store, "block_conflict") == 1


# --- Trennen und Freigeben ----------------------------------------------------------------


def test_disconnect_in_an_excluded_net_is_refused(store: Store) -> None:
    incident_id = _known(store, MAC_A, WORK)
    firewall = Firewall()
    with pytest.raises(TransitionError, match="ausgenommen"):
        disconnect(store, firewall, incident_id, now=T0, exclude_nets=NETS)
    assert firewall.calls == [] and store.block(MAC_A) is None


def test_release_in_an_excluded_net_works(store: Store) -> None:
    firewall = _blocked(store)
    release(store, firewall, MAC_A, now=LATER)
    assert firewall.ips == set() and store.block(MAC_A) is None


def test_dashboard_knows_the_excluded_nets(path: Path) -> None:
    env = {"ALUCO_DASHBOARD_PASSWORD": "x" * 12, "ALUCO_DB_PATH": str(path)}
    with pytest.raises(ConfigError):
        WebConfig.from_env(env | {"ALUCO_EXCLUDE_NETS": "firma"})
    cfg = WebConfig.from_env(env | {"ALUCO_EXCLUDE_NETS": "198.51.100.0/24"})
    with contextlib.closing(Store(path)) as store:
        _seen(store, MAC_A, WORK, utcnow())
        _seen(store, MAC_B, IP_B, utcnow())
        for mac in (MAC_A, MAC_B):
            set_trust(store, mac, TrustLevel.KNOWN)
        incident_id, normal = _incident(store, MAC_A), _incident(store, MAC_B)
    firewall = Firewall()
    origin = {"Origin": "http://testserver"}
    with TestClient(create_app(cfg, blocker=firewall)) as client:
        client.post("/login", data={"password": "x" * 12}, headers=origin)
        page = client.get("/incidents").text
        data = {"status": "disconnected", "confirm": "ja"}
        answer = client.post(f"/incidents/{incident_id}/status", data=data, headers=origin)
        assert answer.status_code == 409 and "ausgenommen" in answer.text
        assert firewall.calls == []
        client.post(f"/incidents/{normal}/status", data=data, headers=origin)
        assert firewall.ips == {IP_B}
    # Der Knopf sagt es schon vorher; im normalen Netz ist er benutzbar.
    assert page.count("Ausgenommenes Netz") == page.count("wirklich vom Internet trennen") > 0


def test_message_stays_visible_for_unclassified_devices(store: Store, push: Push) -> None:
    firewall = _blocked(store)
    _run(store, firewall, LATER)
    set_trust(store, MAC_A, TrustLevel.UNKNOWN)
    assert _events(store, "block_excluded") == 1


def test_known_conflict_becomes_urgent_in_an_excluded_net(store: Store, push: Push) -> None:
    """Vor der Ausnahme war es ein bekanntes Gerät, jetzt womöglich ein Firmengerät."""
    firewall = _blocked(store, BlockOrigin.PREEXISTING)
    _seen(store, MAC_B, WORK, T0 + MINUTE)
    resync(store, firewall, now=T0 + MINUTE)
    assert _events(store, "block_conflict") == 1
    for n in range(3):
        _run(store, firewall, LATER + n * MINUTE, (STRANGER, WORK, True))
    assert _events(store, "block_conflict") == 2 and push.sent == ["5"]


def test_old_move_inside_an_excluded_net_is_not_followed(store: Store, push: Push) -> None:
    firewall = _blocked(store)
    _seen(store, MAC_A, OTHER_WORK, T0 + MINUTE)
    _run(store, firewall, T0 + 2 * MINUTE)
    assert firewall.ips == {WORK} and firewall.calls == []
    assert _events(store, "block_excluded") == 1 and push.sent == ["3"]


# --- Kommen und Gehen -----------------------------------------------------------------------

COMES_AND_GOES: tuple[tuple[Seen, ...], ...] = (((STRANGER, WORK, True),), ()) * 4


def test_conflict_stays_while_the_device_is_in_a_normal_net(store: Store, push: Push) -> None:
    """Das getrennte Gerät ist zu Hause, das Firmengerät kommt und geht."""
    firewall = _blocked(store, BlockOrigin.PREEXISTING)
    for n, seen in enumerate(COMES_AND_GOES):
        _run(store, firewall, LATER + n * MINUTE, (MAC_A, IP_A, True), *seen)
        assert _state(store) is BlockState.CONFLICT, n
    assert push.sent == ["5"] and firewall.ips == {WORK}


def test_conflict_stays_while_both_are_online(store: Store, push: Push) -> None:
    firewall = _blocked(store, BlockOrigin.PREEXISTING)
    _run(store, firewall, LATER, (STRANGER, WORK, True))
    _run(store, firewall, LATER + MINUTE, *STAYS["beide"])
    assert _state(store) is BlockState.CONFLICT and push.sent == ["5"]


def _broken() -> None:
    raise AdapterError("Zeitüberschreitung")


def test_failed_lifting_is_reported_once(store: Store, push: Push) -> None:
    firewall = _blocked(store)
    firewall.before_unblock = _broken
    for n, seen in enumerate(COMES_AND_GOES):
        _run(store, firewall, LATER + 6 * n * MINUTE, *seen)
    assert push.sent == ["5"] and _state(store) is BlockState.RELEASE_FAILED
    # Das getrennte Gerät ist allein wieder da: Die Sperre gilt weiter.
    firewall.before_unblock = lambda: None
    _run(store, firewall, LATER + timedelta(hours=2), (MAC_A, WORK, True))
    assert firewall.ips == {WORK} and _state(store) is BlockState.ACTIVE


def test_stuck_second_address_in_an_excluded_net(store: Store, push: Push) -> None:
    """Die Sperre folgte ins Heimnetz, die alte Adresse klemmt noch im Alias."""
    firewall = _blocked(store)
    firewall.before_unblock = _broken
    _run(store, firewall, LATER, (MAC_A, IP_A, True))
    assert firewall.ips == {IP_A, WORK} and push.sent == ["3"]
    for n, seen in enumerate(COMES_AND_GOES, start=1):
        _run(store, firewall, LATER + 6 * n * MINUTE, (MAC_A, IP_A, True), *seen)
    assert push.sent == ["3", "5"]  # dringend, sobald ein anderes Gerät betroffen ist


def test_old_conflict_does_not_make_other_messages_urgent(store: Store, push: Push) -> None:
    firewall = _blocked(store, BlockOrigin.PREEXISTING)
    _run(store, firewall, LATER, (STRANGER, WORK, True))
    set_trust(store, MAC_B, TrustLevel.KNOWN)
    disconnect(store, firewall, _incident(store, MAC_B, "zweites", LATER), now=LATER)
    firewall.ips.discard(IP_B)  # von Hand entfernt
    _run(store, firewall, LATER + MINUTE, (STRANGER, WORK, True))
    assert _events(store, "block_missing") == 1 and push.sent == ["5", "3"]


def test_offline_sighting_in_a_normal_net_is_no_move(store: Store, push: Push) -> None:
    firewall = _blocked(store)
    _run(store, firewall, LATER, (MAC_A, IP_A, False))
    assert firewall.ips == {WORK} and _events(store, "block_excluded") == 1


def test_known_device_in_an_excluded_net_is_not_named(store: Store, push: Push) -> None:
    """Auch ein Gerät aus dem Inventar bleibt ungenannt, wenn es dort die Adresse hält."""
    laptop = "00:00:5e:00:53:05"
    firewall = _blocked(store, BlockOrigin.PREEXISTING)
    _seen(store, laptop, WORK, T0 + MINUTE)
    device = store.device(laptop)
    assert device is not None
    with store.transaction():
        store.save_device(replace(device, name="GEHEIM-LAPTOP"))
    _run(store, firewall, LATER, (laptop, WORK, True))
    events = [e for e in store.events(limit=50) if e.tag == "block_conflict"]
    assert len(events) == 1
    assert "GEHEIM-LAPTOP" not in events[0].title + events[0].detail


@pytest.mark.parametrize("taken", [True, False])
def test_unfinished_disconnect_is_urgent_only_for_another_device(
    store: Store, push: Push, taken: bool
) -> None:
    _seen(store, MAC_B, IP_B)
    incident_id = _known(store, MAC_A, WORK)
    firewall = Firewall()

    def crash() -> None:
        raise Crash

    firewall.after_block = crash
    with pytest.raises(Crash):
        disconnect(store, firewall, incident_id, now=T0)
    _run(store, firewall, LATER, *([(STRANGER, WORK, True)] if taken else []))
    assert firewall.ips == set() and store.block(MAC_A) is None
    assert push.sent == ["5" if taken else "3"]


def test_refusal_does_not_name_a_protected_device(store: Store) -> None:
    incident_id = _known(store, MAC_A, WORK)
    _seen(store, MAC_B, OTHER_WORK)
    with store.transaction():
        for mac, name in ((MAC_A, "Gast"), (MAC_B, "GEHEIM-LAPTOP")):
            device = store.device(mac)
            assert device is not None
            store.save_device(replace(device, name=name, hostname="gleich"))
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    with pytest.raises(TransitionError) as error:
        disconnect(store, Firewall(), incident_id, now=T0, exclude_nets=NETS)
    assert "ausgenommen" in str(error.value) and "GEHEIM" not in str(error.value)


@pytest.mark.parametrize("raw", ["198.51.100.0/24", "::ffff:198.51.100.0/120", "::ffff:0:0/96"])
@pytest.mark.parametrize("ip", [WORK, f"::ffff:{WORK}"])
def test_every_spelling_of_an_ipv4_net_works(raw: str, ip: str) -> None:
    assert in_networks(ip, parse_networks(raw))


def test_ipv6_nets_still_contain_mapped_addresses() -> None:
    assert in_networks(f"::ffff:{WORK}", parse_networks("::/0"))
    assert not in_networks(WORK, parse_networks("::/0"))


def _at_home(online: bool) -> Seen:
    return (MAC_A, IP_A, online)


@pytest.mark.parametrize("own", [False, True], ids=["fremder-eintrag", "nicht-eingestuft"])
def test_device_that_comes_and_goes_at_home_is_reported_once(
    store: Store, push: Push, own: bool
) -> None:
    """Kein anderes Gerät beteiligt; die Sperre darf ihm nur nicht folgen."""
    firewall = _blocked(store, BlockOrigin.ALUCO if own else BlockOrigin.PREEXISTING)
    if own:
        set_trust(store, MAC_A, TrustLevel.UNKNOWN)
    for n in range(8):
        _run(store, firewall, LATER + n * MINUTE, _at_home(n % 2 == 0))
    assert push.sent == ["3"] and firewall.ips == {WORK}


def test_device_that_alternates_between_both_nets_is_reported_once(
    store: Store, push: Push
) -> None:
    firewall = _blocked(store, BlockOrigin.PREEXISTING)
    for n in range(8):
        seen = _at_home(True) if n % 2 == 0 else (MAC_A, WORK, True)
        _run(store, firewall, LATER + n * MINUTE, seen)
    assert push.sent == ["3"] and firewall.ips == {WORK}


@pytest.mark.parametrize("days", [1, 30])
def test_new_takeover_after_a_settled_conflict_is_urgent_again(
    store: Store, push: Push, days: int
) -> None:
    firewall = _blocked(store, BlockOrigin.PREEXISTING)
    _run(store, firewall, LATER, _at_home(True), (STRANGER, WORK, True))
    assert push.sent == ["5"]
    _run(store, firewall, LATER + MINUTE, (MAC_A, WORK, True))
    assert _state(store) is BlockState.ACTIVE and push.sent == ["5"]
    _run(store, firewall, LATER + timedelta(days=days), (STRANGER, WORK, True))
    assert _state(store) is BlockState.CONFLICT and push.sent == ["5", "5"]


def test_both_online_is_not_urgent_but_a_takeover_is(store: Store, push: Push) -> None:
    firewall = _blocked(store, BlockOrigin.PREEXISTING)
    _run(store, firewall, LATER, _at_home(True))
    for n in (1, 2):
        _run(store, firewall, LATER + n * MINUTE, *STAYS["beide"])
    assert push.sent == ["3"]
    _run(store, firewall, LATER + 3 * MINUTE, (STRANGER, WORK, True))
    assert push.sent == ["3", "5"]
