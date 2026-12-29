"""``compose.yaml`` nennt jede Variable je Container einzeln. Fehlt dort eine, wirkt sie in der
Standard-Installation nicht – ohne Fehler und ohne Meldung. Diese Tests halten beide Seiten
zusammen: was der Code liest und was der Container bekommt."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aluco.adapters.netalertx import NetAlertX
from aluco.config import Config
from aluco.model import DeviceSighting
from aluco.runner import build_runner
from aluco.store import Store
from aluco.web import WebConfig

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = (ROOT / "compose.yaml").read_text(encoding="utf-8")

# Liest der Code, bekommt der Container aber nicht – jeweils mit Grund.
NOT_PASSED = {
    "aluco": {},
    "aluco-web": {
        "ALUCO_AI_MAX_PER_RUN": "begrenzt nur die Läufe des Runners",
        "OPNSENSE_ARP": "die ARP-Tabelle liest nur der Runner",
    },
}


class _Recorder(dict[str, str]):
    """Umgebung, die sich merkt, welche Variablen gelesen wurden."""

    def __init__(self, values: dict[str, str]) -> None:
        super().__init__(values)
        self.read: set[str] = set()

    def get(self, key: str, default: str | None = None) -> str | None:  # type: ignore[override]
        self.read.add(key)
        return super().get(key, default)


def _environment(service: str) -> dict[str, str]:
    """``environment`` eines Dienstes. Ohne YAML-Bibliothek; die Einrückung ist fest."""
    block = re.search(rf"^  {service}:\n((?:    .*\n|\s*\n)+)", COMPOSE, re.MULTILINE)
    assert block is not None, service
    env = re.search(r"^    environment:\n((?:      .*\n)+)", block[1], re.MULTILINE)
    assert env is not None, service
    return dict(re.findall(r"^      ([A-Z][A-Z0-9_]*): (.*)$", env[1], re.MULTILINE))


RUNNER = {"NETALERTX_URL": "http://192.0.2.10", "NETALERTX_API_TOKEN": "t"}
DASHBOARD = {"ALUCO_DASHBOARD_PASSWORD": "x" * 12}
# Manche Variablen liest der Code nur, wenn eine andere gesetzt ist, z. B. den Schlüssel des
# gewählten KI-Anbieters. Darum mehrere Umgebungen.
VARIANTS: tuple[dict[str, str], ...] = (
    {},
    {"ALUCO_AI_ENABLED": "true", "ALUCO_AI_PROVIDER": "claude", "ANTHROPIC_API_KEY": "k"},
    {
        "ALUCO_AI_ENABLED": "true",
        "ALUCO_AI_PROVIDER": "openrouter",
        "ALUCO_AI_MODEL": "a/b",
        "OPENROUTER_API_KEY": "k",
    },
)


@pytest.mark.parametrize(
    ("service", "load", "env"),
    [("aluco", Config.from_env, RUNNER), ("aluco-web", WebConfig.from_env, DASHBOARD)],
)
def test_container_gets_every_variable_the_code_reads(
    service: str, load: Callable[[dict[str, str]], object], env: dict[str, str]
) -> None:
    read: set[str] = set()
    for variant in VARIANTS:
        recorder = _Recorder(env | variant)
        load(recorder)
        read |= recorder.read
    assert {"ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"} <= read  # sonst prüft der Test zu wenig
    assert read - _environment(service).keys() == NOT_PASSED[service].keys()


@pytest.mark.parametrize("service", ["aluco", "aluco-web"])
def test_no_value_is_fixed_in_compose(service: str) -> None:
    """Ein fester Wert überstimmt die ``.env`` genauso still wie eine fehlende Zeile."""
    fixed = {k for k, v in _environment(service).items() if not v.startswith("${" + k + ":-")}
    assert fixed == {"ALUCO_DB_PATH"}  # Pfad im Container, nicht einstellbar


def test_every_documented_variable_is_used_in_compose() -> None:
    template = (ROOT / ".env.example").read_text(encoding="utf-8")
    documented = set(re.findall(r"^(?:# )?([A-Z][A-Z0-9_]*)=", template, re.MULTILINE))
    used = set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)", COMPOSE))
    assert "ALUCO_EXCLUDE_NETS" in documented
    assert documented - used == set()


@pytest.mark.parametrize("silent", ["", "12"])  # leer oder der Standard aus compose.yaml
def test_settings_that_were_not_passed_keep_their_default(silent: str) -> None:
    assert _environment("aluco")["ALUCO_DNS_SILENT_HOURS"] == "${ALUCO_DNS_SILENT_HOURS:-12}"
    assert _environment("aluco-web")["ALUCO_AGENT_DOH_EXTRA"] == "${ALUCO_AGENT_DOH_EXTRA:-}"
    runner = Config.from_env(RUNNER | {"ALUCO_DNS_SILENT_HOURS": silent})
    assert runner == Config.from_env(RUNNER)
    dashboard = WebConfig.from_env(DASHBOARD | {"ALUCO_AGENT_DOH_EXTRA": ""})
    assert dashboard == WebConfig.from_env(DASHBOARD)


def test_silent_agent_alarm_is_off_by_default_everywhere() -> None:
    assert _environment("aluco")["ALUCO_AGENT_SILENT_HOURS"] == "${ALUCO_AGENT_SILENT_HOURS:-0}"
    template = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert re.findall(r"^ALUCO_AGENT_SILENT_HOURS=(.*)$", template, re.MULTILINE) == ["0"]
    for value in ("", "0"):
        cfg = Config.from_env(RUNNER | {"ALUCO_AGENT_SILENT_HOURS": value})
        assert cfg == Config.from_env(RUNNER) and cfg.agent_silent_hours == 0


def test_excluded_networks_reach_the_runner_unchanged() -> None:
    assert _environment("aluco")["ALUCO_EXCLUDE_NETS"] == "${ALUCO_EXCLUDE_NETS:-}"


def test_excluded_networks_take_effect_and_are_logged(
    store: Store, tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Von der Einstellung bis zum Inventar, so wie der Dienst den Runner baut."""
    now = datetime(2026, 1, 1, tzinfo=UTC)
    seen = [
        DeviceSighting(mac="00:00:5e:00:53:01", at=now, ip="192.0.2.20", online=True),
        DeviceSighting(mac="00:00:5e:00:53:02", at=now, ip="198.51.100.20", online=True),
    ]
    monkeypatch.setattr(NetAlertX, "fetch_sightings", lambda _self: list(seen))
    env = RUNNER | {
        "ALUCO_DB_PATH": str(tmp_path / "a.db"),
        "ALUCO_THREAT_FEEDS": "off",
        "ALUCO_NRD_FEEDS": "off",
    }
    nets = {"ALUCO_EXCLUDE_NETS": "198.51.100.0/24, 203.0.113.0/24"}
    with caplog.at_level("INFO", logger="aluco"):
        build_runner(Config.from_env(env), store)
        assert "ALUCO_EXCLUDE_NETS" not in caplog.text
        runner = build_runner(Config.from_env(env | nets), store)
    assert "2 Netz(e) ausgenommen" in caplog.text
    assert "198.51.100" not in caplog.text
    runner.run_once(now=now)
    assert [d.mac for d in store.devices()] == ["00:00:5e:00:53:01"]
