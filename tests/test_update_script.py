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
    echo "$SERVICES"
    case "$*" in *"--profile https"*) echo caddy ;; esac  # wie Compose: nur mit Profil
    exit 0 ;;
  *" pull "*) [ "$FAIL" = pull ] && { echo "manifest unknown" >&2; exit 1; }; exit 0 ;;
  *" up "*) [ "$FAIL" = up ] && exit 1; exit 0 ;;
  inspect*) [ "$FAIL" = health ] && echo unhealthy || echo healthy ;;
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


def _services() -> dict[str, str]:
    """Dienst → Abschnitt aus ``compose.yaml`` (ohne YAML-Bibliothek; feste Einrückung)."""
    services = (ROOT / "compose.yaml").read_text(encoding="utf-8").split("\nservices:\n")[1]
    return dict(re.findall(r"^  ([a-z-]+):\n((?:    .*\n|\s*\n)+)", services, re.MULTILINE))


def _images() -> dict[str, str]:
    return {n: re.findall(r"^    image: (\S+)", b, re.MULTILINE)[0] for n, b in _services().items()}


def _update(
    tmp_path: Path, https: bool, fail: str = "", backup: int = 0, without: str = ""
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    scripts, fakes = tmp_path / "scripts", tmp_path / "bin"
    scripts.mkdir()
    fakes.mkdir()
    shutil.copy(ROOT / "scripts" / "update.sh", scripts)
    for path, text in (
        (scripts / "backup.sh", '#!/bin/sh\necho backup >>"$CALLS"\nexit ${BACKUP:-0}\n'),
        (fakes / "sleep", "#!/bin/sh\n"),
        (
            fakes / "git",
            '#!/bin/sh\necho "git $*" >>"$CALLS"\n[ "$1" = describe ] && echo v9.9.9\nexit 0\n',
        ),
        (fakes / "docker", FAKE_DOCKER),
    ):
        path.write_text(text)
        path.chmod(0o755)
    calls = tmp_path / "calls"
    calls.touch()
    services = [name for name in _images() if name != "caddy"]
    env = {
        "PATH": f"{fakes}:{os.environ['PATH']}",
        "CALLS": str(calls),
        "HTTPS": "1" if https else "0",
        "SERVICES": "\n".join(services),
        "FAIL": fail,
        "BACKUP": str(backup),
        "ALUCO_UPDATE_WITHOUT_BACKUP": without,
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
    assert any(" build " in c for c in calls)
    # Mit HTTPS gehört Caddy bei jedem Schritt dazu, sonst fehlte er beim Update.
    for step in (" config ", " pull ", " up "):
        [call] = [c for c in calls if step in c]
        assert ("--profile https" in call) is https, call


def test_update_makes_the_backup_first(tmp_path: Path) -> None:
    _, calls = _update(tmp_path, https=True)
    changing = ("git fetch", "git checkout", "git merge", " pull ", " build ", " up ")
    first = next(i for i, c in enumerate(calls) if any(word in c for word in changing))
    assert calls.count("backup") == 1 and calls.index("backup") < first


def test_update_stops_when_the_backup_fails(tmp_path: Path) -> None:
    done, calls = _update(tmp_path, https=True, backup=1)
    assert done.returncode == 1
    assert not any("git fetch" in c for c in calls)


def test_update_stops_when_there_is_no_database_to_back_up(tmp_path: Path) -> None:
    """Meist fehlt das Laufwerk oder ``ALUCO_DATA_DIR`` ist falsch: Daten gibt es dann doch."""
    done, calls = _update(tmp_path, https=True, backup=3)
    assert done.returncode == 3 and "nichts geändert" in done.stderr
    assert "ALUCO_UPDATE_WITHOUT_BACKUP=1 scripts/update.sh main" in done.stderr
    assert not any("git fetch" in c or " up " in c for c in calls)


@pytest.mark.parametrize(("backup", "code"), [(3, 0), (1, 1)])
def test_update_without_backup_only_on_request(tmp_path: Path, backup: int, code: int) -> None:
    """Die Angabe gilt nur für eine fehlende Datenbank, nicht für eine gescheiterte Sicherung."""
    done, _ = _update(tmp_path, https=True, backup=backup, without="1")
    assert done.returncode == code
    assert ("Weiter ohne Sicherung" in done.stdout) is (code == 0)


def test_update_fails_when_the_dashboard_is_not_healthy(tmp_path: Path) -> None:
    done, _ = _update(tmp_path, https=True, fail="health")
    assert done.returncode == 1 and "Dashboard nicht gesund" in done.stderr
    assert "Fertig" not in done.stdout


def test_images_built_only_here_are_never_pulled() -> None:
    """Das Skript der alten Version ruft ``pull`` schon mit der neuen ``compose.yaml`` auf. Nur
    diese Zeile verhindert dort den Abbruch."""
    without_build = {
        name
        for name, block in _services().items()
        if _images()[name] == LOCAL_IMAGE and not re.search(r"^    build:", block, re.MULTILINE)
    }
    assert without_build == {"aluco-web"}
    for name in without_build:
        assert re.search(r"^    pull_policy: never\b", _services()[name], re.MULTILINE), name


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
