"""``scripts/update.sh`` ohne Netz und ohne Docker: ``docker``, ``git`` und die Sicherung sind
Attrappen. Der Dienst ``aluco-web`` nutzt ein nur lokal gebautes Image ohne eigenes ``build``;
Compose würde es aus dem Netz laden wollen, und das Update bräche ab."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LOCAL_IMAGE = "aluco:local"

FAKE_DOCKER = """#!/bin/sh
echo "$*" >>"$CALLS"
case "$*" in
  *"ps --services"*) echo aluco; [ "$HTTPS" = 1 ] && echo caddy; exit 0 ;;
  *"config --services"*)
    [ "$FAIL" = config ] && exit 1
    echo "$SERVICES"; exit 0 ;;
  *" pull "*) [ "$FAIL" = pull ] && { echo "manifest unknown" >&2; exit 1; }; exit 0 ;;
  *" up "*) [ "$FAIL" = up ] && exit 1; exit 0 ;;
  inspect*) echo healthy ;;
esac
"""


BASH = shutil.which("bash") or "/bin/bash"


def _bash_version() -> tuple[int, int]:
    out = subprocess.run(  # noqa: S603 – fester Befehl
        [BASH, "-c", "echo ${BASH_VERSINFO[0]} ${BASH_VERSINFO[1]}"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    return int(out[0]), int(out[1])


# Ältere bash (macOS) lehnt leere Felder mit ``set -u`` ab; das Skript läuft auf dem Server.
OLD_BASH = pytest.mark.skipif(_bash_version() < (4, 4), reason="bash zu alt für das Skript")


def _images() -> dict[str, str]:
    """Dienst → Image aus ``compose.yaml`` (ohne YAML-Bibliothek; die Einrückung ist fest)."""
    services = (ROOT / "compose.yaml").read_text(encoding="utf-8").split("\nservices:\n")[1]
    blocks = re.findall(r"^  ([a-z-]+):\n((?:    .*\n|\s*\n)+)", services, re.MULTILINE)
    return {name: re.findall(r"^    image: (\S+)", b, re.MULTILINE)[0] for name, b in blocks}


def _update(
    tmp_path: Path, https: bool, fail: str = ""
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    scripts, fakes = tmp_path / "scripts", tmp_path / "bin"
    scripts.mkdir()
    fakes.mkdir()
    shutil.copy(ROOT / "scripts" / "update.sh", scripts)
    for path, text in (
        (scripts / "backup.sh", "#!/bin/sh\n"),
        (fakes / "git", '#!/bin/sh\n[ "$1" = describe ] && echo v9.9.9\nexit 0\n'),
        (fakes / "docker", FAKE_DOCKER),
    ):
        path.write_text(text)
        path.chmod(0o755)
    calls = tmp_path / "calls"
    calls.touch()
    services = [name for name in _images() if https or name != "caddy"]
    env = {
        "PATH": f"{fakes}:{os.environ['PATH']}",
        "CALLS": str(calls),
        "HTTPS": "1" if https else "0",
        "SERVICES": "\n".join(services),
        "FAIL": fail,
    }
    done = subprocess.run(  # noqa: S603 – eigenes Skript mit Attrappen
        [BASH, str(scripts / "update.sh")], env=env, capture_output=True, text=True, timeout=60
    )
    return done, calls.read_text().splitlines()


@pytest.mark.parametrize("https", [pytest.param(False, marks=OLD_BASH), True])
def test_update_pulls_exactly_the_images_that_are_not_built_here(
    tmp_path: Path, https: bool
) -> None:
    done, calls = _update(tmp_path, https)
    assert done.returncode == 0, done.stderr
    [pull] = [c for c in calls if " pull " in c]
    named = {word for word in pull.split() if word in _images()}
    foreign = {name for name, image in _images().items() if image != LOCAL_IMAGE}
    assert {"aluco", "aluco-web"} == _images().keys() - foreign
    assert named == (foreign if https else foreign - {"caddy"})
    assert "--ignore-buildable" in pull  # ein lokal gebautes Caddy (compose.local.yaml)
    assert any(" build " in c for c in calls) and any(" up " in c for c in calls)


@pytest.mark.parametrize("fail", ["config", "pull"])
def test_update_stops_when_a_foreign_image_cannot_be_pulled(tmp_path: Path, fail: str) -> None:
    done, calls = _update(tmp_path, https=True, fail=fail)
    assert done.returncode != 0
    assert not any(" build " in c or " up " in c for c in calls)
    assert "bisherige Version läuft weiter" in done.stderr
    assert "scripts/update.sh main" in done.stderr


def test_update_says_when_the_restart_failed(tmp_path: Path) -> None:
    done, _ = _update(tmp_path, https=True, fail="up")
    assert done.returncode != 0
    assert "docker compose ps" in done.stderr and "läuft weiter" not in done.stderr
