"""``compose.yaml`` nennt jede Variable je Container einzeln. Fehlt dort eine, wirkt sie in der
Standard-Installation nicht – ohne Fehler und ohne Meldung. Diese Tests halten beide Seiten
zusammen: was der Code liest und was der Container bekommt."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

import pytest

from aluco.config import Config
from aluco.runner import build_runner
from aluco.store import Store
from aluco.web import WebConfig

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = (ROOT / "compose.yaml").read_text(encoding="utf-8")

# Liest der Code, bekommt der Container aber nicht – jeweils mit Grund.
NOT_PASSED = {
    "aluco": {
        "ALUCO_DNS_SILENT_HOURS": "fehlt noch, es gilt der Standard",
    },
    "aluco-web": {
        "ALUCO_AGENT_DOH_EXTRA": "fehlt noch, es gilt der Standard",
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


@pytest.mark.parametrize(
    ("service", "load", "env"),
    [
        (
            "aluco",
            Config.from_env,
            {"NETALERTX_URL": "http://192.0.2.10", "NETALERTX_API_TOKEN": "t"},
        ),
        ("aluco-web", WebConfig.from_env, {"ALUCO_DASHBOARD_PASSWORD": "x" * 12}),
    ],
)
def test_container_gets_every_variable_the_code_reads(
    service: str, load: Callable[[dict[str, str]], object], env: dict[str, str]
) -> None:
    recorder = _Recorder(env)
    load(recorder)
    assert len(recorder.read) > 10  # sonst prüft der Test nichts
    missing = recorder.read - _environment(service).keys()
    assert missing == NOT_PASSED[service].keys()


def test_every_documented_variable_is_used_in_compose() -> None:
    template = (ROOT / ".env.example").read_text(encoding="utf-8")
    documented = set(re.findall(r"^(?:# )?([A-Z][A-Z0-9_]*)=", template, re.MULTILINE))
    used = set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)", COMPOSE))
    known_missing = {"ALUCO_DNS_SILENT_HOURS", "ALUCO_AGENT_DOH_EXTRA"}
    assert "ALUCO_EXCLUDE_NETS" in documented
    assert documented - used == known_missing


def test_excluded_networks_reach_the_runner_unchanged() -> None:
    assert _environment("aluco")["ALUCO_EXCLUDE_NETS"] == "${ALUCO_EXCLUDE_NETS:-}"


def test_runner_logs_how_many_networks_are_excluded(
    store: Store, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    env = {
        "NETALERTX_URL": "http://192.0.2.10",
        "NETALERTX_API_TOKEN": "t",
        "ALUCO_DB_PATH": str(tmp_path / "a.db"),
        "ALUCO_THREAT_FEEDS": "off",
        "ALUCO_NRD_FEEDS": "off",
    }
    nets = {"ALUCO_EXCLUDE_NETS": "198.51.100.0/24, 203.0.113.0/24"}
    with caplog.at_level("INFO", logger="aluco"):
        build_runner(Config.from_env(env), store)
        assert "ALUCO_EXCLUDE_NETS" not in caplog.text
        build_runner(Config.from_env(env | nets), store)
    assert "2 Netz(e) ausgenommen" in caplog.text
    assert "198.51.100" not in caplog.text
