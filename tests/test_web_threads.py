"""#115: langsame externe Aufrufe (KI, Firewall) blockieren den Webserver nicht."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from aluco.ai import Judgement
from aluco.devices import set_trust
from aluco.engine import Engine
from aluco.model import DeviceSighting, TrustLevel, utcnow
from aluco.quarantine import disconnect
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, MAC_A

pytestmark = pytest.mark.anyio
ORIGIN = {"Origin": "http://testserver"}
SLOW = 0.6


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class SlowAssessor:
    def judge(self, context: dict[str, Any]) -> Judgement:
        time.sleep(SLOW)  # wie ein langsamer Modellaufruf (synchron)
        return Judgement("beobachten", "mittel", "pruefen", "Unklar.", ["a"], "fake")


class SlowBlocker:
    def __init__(self) -> None:
        self.ips: set[str] = set()

    def block(self, ip: str) -> None:
        self.ips.add(ip)

    def unblock(self, ip: str) -> None:
        time.sleep(SLOW)
        self.ips.discard(ip)

    def blocked(self) -> set[str]:
        return set(self.ips)

    def listed(self) -> set[str]:
        return self.blocked()


def _db(tmp_path: Path) -> tuple[Path, int]:
    path = tmp_path / "t.db"
    s = Store(path)
    now = utcnow()  # trennbar ist nur ein eingestuftes, gerade gesehenes Gerät
    Engine(s).process(sightings=[DeviceSighting(mac=MAC_A, at=now, ip=IP_A)], now=now)
    set_trust(s, MAC_A, TrustLevel.KNOWN)
    incident_id = s.incidents()[0].id or 0
    s.close()
    return path, incident_id


async def _while_slow(app: Any, slow_request: Any) -> bool:
    """True, wenn /healthz fertig ist, bevor ``slow_request`` endet (Server blockiert nicht)."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        await c.post("/login", data={"password": "x" * 12}, headers=ORIGIN)
        done: dict[str, float] = {}

        async def slow() -> httpx.Response:
            r = await slow_request(c)
            done["slow"] = time.monotonic()
            return r

        async def health() -> None:
            await asyncio.sleep(0.1)  # nach dem Start des langsamen Aufrufs
            assert (await c.get("/healthz")).status_code == 200
            done["health"] = time.monotonic()

        r, _ = await asyncio.gather(slow(), health())
        assert r.status_code in (200, 303)
        return done["health"] < done["slow"]


async def test_ai_assessment_does_not_block_other_requests(tmp_path: Path) -> None:
    path, iid = _db(tmp_path)
    app = create_app(WebConfig(db_path=path, password="x" * 12), assessor=SlowAssessor())
    assert await _while_slow(app, lambda c: c.post(f"/incidents/{iid}/assess", headers=ORIGIN))


async def test_disconnect_does_not_block_other_requests(tmp_path: Path) -> None:
    path, iid = _db(tmp_path)

    class SlowOnBlock(SlowBlocker):
        def block(self, ip: str) -> None:
            time.sleep(SLOW)
            super().block(ip)

    app = create_app(WebConfig(db_path=path, password="x" * 12), blocker=SlowOnBlock())
    assert await _while_slow(
        app,
        lambda c: c.post(
            f"/incidents/{iid}/status",
            data={"status": "disconnected", "confirm": "ja"},
            headers=ORIGIN,
        ),
    )


async def test_release_does_not_block_other_requests(tmp_path: Path) -> None:
    path, iid = _db(tmp_path)
    blocker = SlowBlocker()
    s = Store(path)
    disconnect(s, blocker, iid)
    s.close()
    app = create_app(WebConfig(db_path=path, password="x" * 12), blocker=blocker)
    assert await _while_slow(app, lambda c: c.post(f"/devices/{MAC_A}/release", headers=ORIGIN))
    assert blocker.ips == set()
