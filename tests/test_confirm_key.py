"""Eingabetaste auf Knöpfen mit Rückfrage: Gehalten darf sie die Rückfrage nicht bestätigen.

``aluco.js`` läuft hier in Node mit nachgebauten Ereignissen. Wie ein Browser den Dialog
bedient, prüft dieser Test nicht; entscheidend ist, dass er erst beim Loslassen aufgeht."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parent.parent / "src" / "aluco" / "web"
NODE = shutil.which("node")

HARNESS = """
const on = {};
const listen = (type, handler) => { on[type] = handler; };
globalThis.Element = class {
  constructor(confirm) { this.confirm = confirm; this.clicks = 0; }
  closest() { return this.confirm ? this : null; }
  click() { this.clicks++; }
};
globalThis.document = { addEventListener: listen };
globalThis.window = { addEventListener: listen };
require(process.argv[1]);
const ask = new Element(true), other = new Element(false), out = [];
for (const [type, key, where, repeat] of JSON.parse(process.argv[2])) {
  let prevented = false;
  on[type]({ key, repeat: !!repeat, target: where === "ask" ? ask : other,
             preventDefault() { prevented = true; } });
  out.push([ask.clicks, prevented]);
}
console.log(JSON.stringify(out));
"""

DOWN, HELD, UP = ("keydown", "Enter", "ask"), ("keydown", "Enter", "ask", True), ("keyup", "Enter")


@pytest.mark.skipif(NODE is None, reason="Node fehlt")
@pytest.mark.parametrize(
    ("events", "clicks"),
    [
        pytest.param([DOWN, (*UP, "ask")], [0, 1], id="kurz"),
        pytest.param([DOWN, HELD, HELD, (*UP, "ask")], [0, 0, 0, 1], id="gehalten"),
        pytest.param([HELD, HELD, (*UP, "ask")], [0, 0, 0], id="woanders-gedrueckt"),
        pytest.param([DOWN, (*UP, "other"), (*UP, "ask")], [0, 0, 0], id="woanders-losgelassen"),
        pytest.param([DOWN, ("blur", "", "other"), (*UP, "ask")], [0, 0, 0], id="fenster-weg"),
    ],
)
def test_enter_asks_only_after_the_key_is_up(events: list[tuple], clicks: list[int]) -> None:
    done = subprocess.run(  # noqa: S603 – fester Befehl
        [str(NODE), "-e", HARNESS, str(WEB / "static" / "aluco.js"), json.dumps(events)],
        capture_output=True,
        text=True,
        check=True,
    )
    seen = json.loads(done.stdout)
    assert [n for n, _ in seen] == clicks
    # Der Browser darf den Knopf beim Drücken nie selbst auslösen.
    assert all(prevented for e, (_, prevented) in zip(events, seen, strict=True) if e[0] == DOWN[0])


def test_every_question_is_covered() -> None:
    """Das Skript achtet auf ``button[hx-confirm]``; andere Elemente mit Rückfrage fielen durch."""
    assert "/static/aluco.js" in (WEB / "templates" / "base.html").read_text(encoding="utf-8")
    tags = [
        tag
        for page in (WEB / "templates").glob("*.html")
        for tag in re.findall(r"<(\w+)[^<]*?\shx-confirm=", page.read_text(encoding="utf-8"))
    ]
    assert len(tags) == 3 and set(tags) == {"button"}
