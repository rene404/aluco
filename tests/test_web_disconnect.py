"""Trennen im Dashboard: Der Knopf muss selbst senden, was der Server verlangt.

htmx liest ``hx-vals`` und ``hx-confirm`` nur an dem Element, das die Anfrage auslöst, und an
dessen Eltern. Stehen sie an einem Knopf, dessen Formular sendet, gehen sie verloren: keine
Rückfrage, keine Bestätigung, und der Server lehnt ab.
"""

from __future__ import annotations

import json
from html.parser import HTMLParser
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from aluco.devices import set_trust
from aluco.engine import Engine
from aluco.model import DeviceSighting, TrustLevel, utcnow
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, MAC_A

ORIGIN = {"Origin": "http://testserver"}
HX = {"HX-Request": "true"} | ORIGIN


class Firewall:
    def __init__(self) -> None:
        self.ips: set[str] = set()

    def listed(self) -> set[str]:
        return set(self.ips)

    blocked = listed

    def block(self, ip: str) -> None:
        self.ips.add(ip)

    def unblock(self, ip: str) -> None:
        self.ips.discard(ip)


class Tags(HTMLParser):
    def __init__(self, page: str) -> None:
        super().__init__()
        self.found: list[dict[str, str]] = []
        self.feed(page)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.found.append({"tag": tag} | {k: v or "" for k, v in attrs})


@pytest.fixture
def firewall() -> Firewall:
    return Firewall()


@pytest.fixture
def client(tmp_path: Path, firewall: Firewall) -> TestClient:
    path = tmp_path / "aluco.db"
    s = Store(path)
    now = utcnow()
    engine = Engine(s)
    engine.process([DeviceSighting(mac="00:00:5e:00:53:09", at=now)], now=now, learn_only=True)
    engine.process([DeviceSighting(mac=MAC_A, at=now, ip=IP_A, online=True)], now=now)
    set_trust(s, MAC_A, TrustLevel.IOT)
    s.close()
    app = create_app(WebConfig(db_path=path, password="x" * 12), blocker=firewall)
    client = TestClient(app, follow_redirects=False)
    assert client.post("/login", data={"password": "x" * 12}, headers=ORIGIN).status_code == 303
    return client


def _button(client: TestClient) -> dict[str, str]:
    tags = Tags(client.get("/incidents").text).found
    return next(t for t in tags if t["tag"] == "button" and t.get("value") == "disconnected")


def test_button_sends_its_own_confirmation(client: TestClient, firewall: Firewall) -> None:
    """Genau das senden, was am Knopf steht: Das Gerät ist danach getrennt."""
    button = _button(client)
    assert IP_A in button["hx-confirm"]
    data = {button["name"]: button["value"], "note": ""} | json.loads(button["hx-vals"])
    r = client.post(button["hx-post"], data=data, headers=HX)
    assert r.status_code == 200, r.text
    assert firewall.ips == {IP_A}


def test_without_confirmation_nothing_is_blocked(client: TestClient, firewall: Firewall) -> None:
    url = _button(client).get("hx-post") or "/incidents/1/status"
    r = client.post(url, data={"status": "disconnected"}, headers=HX)
    assert r.status_code == 400 and firewall.ips == set()


def test_every_question_belongs_to_the_element_that_sends(client: TestClient) -> None:
    pages = [client.get("/incidents").text]
    button = _button(client)
    client.post("/incidents/1/status", data={"status": "disconnected", "confirm": "ja"}, headers=HX)
    pages.append(client.get(f"/devices/{MAC_A}").text)
    asking = [t for p in pages for t in Tags(p).found if {"hx-confirm", "hx-vals"} & t.keys()]
    assert button in asking and len(asking) >= 2  # Trennen und Freigeben
    assert all("hx-post" in t for t in asking)
