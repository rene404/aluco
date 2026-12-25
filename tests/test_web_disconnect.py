"""Trennen im Dashboard: Der Knopf muss selbst senden, was der Server verlangt.

htmx liest ``hx-vals`` und ``hx-confirm`` nur an dem Element, das die Anfrage auslöst, und an
dessen Eltern. Stehen sie an einem Knopf, dessen Formular sendet, gehen sie verloren: keine
Rückfrage, keine Bestätigung, und der Server lehnt ab.
"""

from __future__ import annotations

import json
import sqlite3
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from starlette.testclient import TestClient

from aluco.devices import set_trust
from aluco.engine import Engine
from aluco.model import DeviceSighting, TrustLevel, utcnow
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B

ORIGIN = {"Origin": "http://testserver"}
HX = {"HX-Request": "true"} | ORIGIN
DAY = ("2026-12-01T00:00:00+00:00", "2026-12-01T00:00:00+00:00")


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
    for mac, ip, name in ((MAC_B, IP_B, "geraet-b"), (MAC_A, IP_A, "geraet-a")):
        engine.process(
            [DeviceSighting(mac=mac, at=now, ip=ip, online=True, hostname=name)], now=now
        )
        set_trust(s, mac, TrustLevel.IOT)
    s.close()
    app = create_app(WebConfig(db_path=path, password="x" * 12), blocker=firewall, assessor=Mock())
    client = TestClient(app, follow_redirects=False)
    assert client.post("/login", data={"password": "x" * 12}, headers=ORIGIN).status_code == 303
    client.db = path  # type: ignore[attr-defined]
    return client


def _button(client: TestClient) -> dict[str, str]:
    tags = Tags(client.get("/incidents").text).found
    buttons = [t for t in tags if t["tag"] == "button" and t.get("value") == "disconnected"]
    assert len(buttons) == 2
    return next(t for t in buttons if IP_A in t["hx-confirm"])


def _press(client: TestClient, button: dict[str, str]) -> Any:
    data = {button["name"]: button["value"], "note": ""} | json.loads(button["hx-vals"])
    return client.post(button["hx-post"], data=data, headers=HX)


def test_button_sends_its_own_confirmation(client: TestClient, firewall: Firewall) -> None:
    """Genau das senden, was am Knopf steht: Das Gerät ist danach getrennt."""
    button = _button(client)
    assert "geraet-a" in button["hx-confirm"] and IP_A in button["hx-confirm"]
    assert not {"hx-target", "hx-trigger"} & button.keys()  # Ziel vom Formular, Klick löst aus
    r = _press(client, button)
    assert r.status_code == 200, r.text
    assert firewall.ips == {IP_A}


def test_without_confirmation_nothing_is_blocked(client: TestClient, firewall: Firewall) -> None:
    url = _button(client).get("hx-post") or "/incidents/1/status"
    r = client.post(url, data={"status": "disconnected"}, headers=HX)
    assert r.status_code == 400 and firewall.ips == set()


def test_form_never_contains_the_confirmation(client: TestClient) -> None:
    """Sonst sperrt der Knopf ohne JavaScript, ohne dass jemand gefragt wurde."""
    fields = [t for t in Tags(client.get("/incidents").text).found if t["tag"] != "button"]
    assert not [t for t in fields if t.get("name") in ("confirm", "ip")]


def test_confirmation_is_for_the_address_shown(client: TestClient, firewall: Firewall) -> None:
    button = _button(client)
    s = Store(client.db)  # type: ignore[attr-defined]
    now = utcnow()
    moved = DeviceSighting(mac=MAC_A, at=now, ip="198.51.100.77", online=True)
    Engine(s).process([moved], now=now)
    s.close()
    r = _press(client, button)
    assert r.status_code == 409 and "hat sich geändert" in r.text
    assert firewall.ips == set()


def test_card_is_locked_while_a_request_runs(client: TestClient) -> None:
    forms = [t for t in Tags(client.get("/incidents").text).found if t["tag"] == "form"]
    forms = [t for t in forms if t.get("hx-post", "").endswith("/status")]
    assert len(forms) == 2
    for form in forms:
        assert form["hx-disabled-elt"] == form["hx-target"] + " button"


def test_status_change_goes_before_the_ai_answer(client: TestClient) -> None:
    """Beide tauschen die Karte aus: Die KI-Antwort darf den neuen Stand nicht überdecken."""
    tags = Tags(client.get("/incidents").text).found
    sync = {t["hx-post"]: t["hx-sync"] for t in tags if t["tag"] == "form" and "hx-sync" in t}
    ids = [p.split("/")[2] for p in sync if p.endswith("/status")]
    assert len(ids) == 2
    for n in ids:
        assert sync[f"/incidents/{n}/status"] == f"#incident-{n}:replace"
        assert sync[f"/incidents/{n}/assess"] == f"#incident-{n}:abort"


def test_stale_page_gets_a_clear_answer(client: TestClient) -> None:
    button = _button(client)
    assert _press(client, button).status_code == 200
    r = _press(client, button)
    assert r.status_code == 409 and "nicht mehr offen" in r.text


def test_every_question_belongs_to_the_element_that_sends(client: TestClient) -> None:
    pages = [client.get("/incidents").text]
    button = _button(client)
    assert _press(client, button).status_code == 200
    pages.append(client.get(f"/devices/{MAC_A}").text)
    with sqlite3.connect(client.db) as db:  # type: ignore[attr-defined]
        db.execute("UPDATE devices SET trust = 'unknown' WHERE mac = ?", (MAC_B,))
        db.execute("INSERT INTO device_domains VALUES (?, 'alt.example', ?, ?)", (MAC_B, *DAY))
    pages.append(client.get(f"/devices/{MAC_B}").text)
    asking = [t for p in pages for t in Tags(p).found if {"hx-confirm", "hx-vals"} & t.keys()]
    assert button in asking and len(asking) == 4  # 2x Trennen, Freigeben, Altdaten löschen
    assert all("hx-post" in t for t in asking)
