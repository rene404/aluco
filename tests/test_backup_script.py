"""``scripts/backup.sh`` ohne Docker: ``docker`` ist eine Attrappe, die den Befehl aus
``as_root_in_container`` hier ausführt. Gepackt wird mit dem echten ``tar``."""

from __future__ import annotations

import fcntl
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BASH = shutil.which("bash") or "/bin/bash"

# "docker run … --entrypoint <Befehl> aluco:local <Argumente>" → "<Befehl> <Argumente>"
FAKE_DOCKER = """#!/bin/sh
echo "$*" | head -1 >>"$CALLS"
case "$*" in *"ps --status running"*) [ "$RUNNING" = 1 ] && echo aluco; exit 0 ;; esac
[ "$1" = run ] || exit 0
while [ "$1" != --entrypoint ]; do shift; done
cmd=$2
shift 3
[ "$cmd" != tar ] || [ -z "$SIGNAL" ] || { kill -"$SIGNAL" $PPID; exit 0; }
exec "$cmd" "$@"
"""

# Als "root": os.chown nur mitschreiben.
FAKE_ROOT_PYTHON = f"""#!/bin/sh
code=$2
shift 2
exec {sys.executable} -c "import os
os.getuid = lambda: 0
os.chown = lambda p, u, g: print('chown', u, g, file=open(os.environ['CALLS'], 'a'))
$code" "$@"
"""


def _default_signals() -> None:
    """Im Hintergrund gestartete Tests erben ein ignoriertes SIGINT."""
    signal.signal(signal.SIGINT, signal.SIG_DFL)


def _run(tmp_path: Path, data_dir: str, **extra: str) -> subprocess.CompletedProcess[str]:
    """Sichert einen Datenordner mit Beispieldateien."""
    _prepare(tmp_path)
    return _start(tmp_path, data_dir, **extra)


def _prepare(tmp_path: Path) -> None:
    scripts, fakes = tmp_path / "scripts", tmp_path / "bin"
    scripts.mkdir()
    fakes.mkdir(exist_ok=True)
    for name in ("backup.sh", "lib.sh"):
        shutil.copy(ROOT / "scripts" / name, scripts)
    (fakes / "docker").write_text(FAKE_DOCKER)
    (fakes / "docker").chmod(0o755)
    (fakes / "python").symlink_to(sys.executable)

    for file in (
        "aluco/threatintel/hagezi.txt",
        "aluco/nrd/nrd7.txt",
        "aluco/nrd/.nrd7.raw.abc",  # Download läuft gerade
        "aluco/firewall.lock",
        "aluco/nrd-notizen.txt",  # nur der Ordner selbst bleibt draußen
        "netalertx/config/app.conf",
        "adguardhome/work/nrd/liste.txt",
    ):
        path = tmp_path / "data" / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
    db = sqlite3.connect(tmp_path / "data" / "aluco" / "aluco.db")
    db.execute("CREATE TABLE t (x)")
    db.close()


def _start(tmp_path: Path, data_dir: str, **extra: str) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}",
        "CALLS": str(tmp_path / "calls"),
        "ALUCO_DATA_DIR": data_dir,
        **extra,
    }
    return subprocess.run(  # noqa: S603 – eigenes Skript mit Attrappe
        [BASH, str(tmp_path / "scripts" / "backup.sh")],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        preexec_fn=_default_signals,
    )


def _backup(tmp_path: Path, data_dir: str) -> set[str]:
    """Liefert die Namen im Archiv ab ``data/``."""
    done = _run(tmp_path, data_dir)
    assert done.returncode == 0, done.stderr
    [archive] = (tmp_path / "backups").iterdir()
    with tarfile.open(archive) as tar:
        names = [m.name for m in tar.getmembers() if m.isfile()]
    return {name[name.index("data/") + len("data/") :] for name in names}


@pytest.mark.parametrize("slash", ["", "/", "//"])
@pytest.mark.parametrize("absolute", [False, True])
def test_backup_leaves_out_what_is_downloaded_again(
    tmp_path: Path, absolute: bool, slash: str
) -> None:
    """Die Listen ändern sich beim Laden. ``tar`` bräche dann ab, und mit ihm Sicherung und
    Update."""
    names = _backup(tmp_path, (str(tmp_path / "data") if absolute else "./data") + slash)
    assert names == {
        "aluco/backup-snapshot.db",
        "aluco/firewall.lock",
        "aluco/nrd-notizen.txt",
        "netalertx/config/app.conf",
        "adguardhome/work/nrd/liste.txt",
    }


def test_a_failed_backup_leaves_nothing_behind(tmp_path: Path) -> None:
    """Das halbe Archiv enthält Zugangsdaten. Das eines anderen Laufs bleibt."""
    (tmp_path / "bin").mkdir()
    tar = tmp_path / "bin" / "tar"
    tar.write_text("#!/bin/sh\necho halb\nexit 1\n")
    tar.chmod(0o755)
    (tmp_path / "backups").mkdir()
    other = tmp_path / "backups" / "aluco-20260101-000000.tar.gz.part"
    other.touch()
    assert _run(tmp_path, "./data").returncode != 0
    assert list((tmp_path / "backups").iterdir()) == [other]
    assert not (tmp_path / "data" / "aluco" / "backup-snapshot.db").exists()


@pytest.mark.parametrize("name", ["INT", "TERM", "HUP"])
def test_an_interrupted_backup_says_so(tmp_path: Path, name: str) -> None:
    """Das Signal kommt, während der Befehl gerade mit Erfolg endet."""
    done = _run(tmp_path, "./data", SIGNAL=name)
    assert done.returncode == 128 + signal.Signals[f"SIG{name}"]
    assert "keine neue Sicherung" in done.stderr and "Sicherung:" not in done.stdout
    assert list((tmp_path / "backups").iterdir()) == []


def test_a_backup_of_a_linked_data_folder_is_refused(tmp_path: Path) -> None:
    _prepare(tmp_path)
    (tmp_path / "data").rename(tmp_path / "platte")
    (tmp_path / "data").symlink_to(tmp_path / "platte")
    done = _start(tmp_path, "./data")
    assert done.returncode == 1 and "symbolischer Link" in done.stderr
    assert str(tmp_path / "platte") in done.stderr
    assert not (tmp_path / "backups").exists()


@pytest.mark.parametrize(
    ("case", "code", "message"),
    [
        ("no_database", 3, "Ist das Laufwerk eingehängt"),
        ("running", 1, "Stimmt ALUCO_DATA_DIR?"),
        ("linked_folder", 1, "symbolischer Link"),
        ("lost_while_packing", 1, "nicht im Archiv gelandet"),
        ("copied_elsewhere", 1, "nicht im Archiv gelandet"),
    ],
)
def test_no_backup_without_the_aluco_database(
    tmp_path: Path, case: str, code: int, message: str
) -> None:
    """Auch eine liegen gebliebene alte Kopie zählt nicht als Datenbank."""
    _prepare(tmp_path)
    aluco = tmp_path / "data" / "aluco"
    if case == "lost_while_packing":
        (tmp_path / "bin" / "tar").write_text(
            f"""#!/bin/sh
[ "$1" = -czf ] && rm -f data/aluco/backup-snapshot.db
exec {shutil.which("tar")} "$@"
"""
        )
        (tmp_path / "bin" / "tar").chmod(0o755)
    elif case == "copied_elsewhere":  # der laufende Dienst nutzt einen anderen Ordner
        shutil.copy(aluco / "aluco.db", aluco / "backup-snapshot.db")
    else:
        (aluco / "aluco.db").rename(aluco / "backup-snapshot.db")
    if case == "linked_folder":
        aluco.rename(tmp_path / "platte")
        aluco.symlink_to(tmp_path / "platte")
    done = _start(
        tmp_path, "./data", RUNNING="1" if case in ("running", "copied_elsewhere") else "0"
    )
    assert done.returncode == code and message in done.stderr
    if code == 3:
        assert f"In {aluco} liegt keine Aluco-Datenbank" in done.stderr
    assert "Sicherung:" not in done.stdout
    assert list((tmp_path / "backups").iterdir()) == []


def test_the_copy_of_a_stopped_service_keeps_the_owner(tmp_path: Path) -> None:
    _prepare(tmp_path)
    (tmp_path / "bin" / "python").unlink()
    (tmp_path / "bin" / "python").write_text(FAKE_ROOT_PYTHON)
    (tmp_path / "bin" / "python").chmod(0o755)
    done = _start(tmp_path, "./data")
    assert done.returncode == 0, done.stderr
    owner = (tmp_path / "data" / "aluco" / "aluco.db").stat()
    calls = (tmp_path / "calls").read_text().splitlines()
    assert f"chown {owner.st_uid} {owner.st_gid}" in calls
    assert all("--init" in c for c in calls if c.startswith("run "))  # sonst wirkt Strg+C nicht


def test_a_second_backup_waits_for_the_first(tmp_path: Path) -> None:
    _prepare(tmp_path)
    folder = os.open(tmp_path, os.O_RDONLY)
    fcntl.flock(folder, fcntl.LOCK_EX)
    release = threading.Timer(1.5, os.close, [folder])
    release.start()
    done = _start(tmp_path, "./data")
    release.join()
    assert done.returncode == 0 and "warte" in done.stderr


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ALUCO_DATA_DIR=./data \t", "./data"),
        ("ALUCO_DATA_DIR=/srv/a b/ \r", "/srv/a b"),
        ("export ALUCO_DATA_DIR=/srv/x", "/srv/x"),
        ("ALUCO_DATA_DIR = ../x", "../x"),
        ("ALUCO_DATA_DIR=", "./data"),
        ("ALUCO_DATA_DIR=/srv/$HOME", None),
        ("ALUCO_DATA_DIR=/srv/x\t# Platte", None),
        ("ALUCO_DATA_DIR='/srv/x'", None),
        ("ALUCO_DATA_DIR=~/x", None),
    ],
)
def test_the_data_folder_is_read_like_compose_does(
    tmp_path: Path, text: str, expected: str | None
) -> None:
    (tmp_path / "env").write_text(f"A=1\n{text}\n", newline="")
    done = subprocess.run(  # noqa: S603 – eigene Hilfsfunktion
        [BASH, "-c", f"source '{ROOT}/scripts/lib.sh'; data_dir '{tmp_path}/env' .env"],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
    )
    if expected is None:
        assert done.returncode == 1 and "(aus .env)" in done.stderr and "../" in done.stderr
    else:
        assert (done.returncode, done.stdout) == (0, expected + "\n")


@pytest.mark.skipif(os.getuid() == 0, reason="root darf alles lesen")
def test_unreadable_settings_are_an_error(tmp_path: Path) -> None:
    """Sonst gälte ``./data``, obwohl in der Datei ein anderer Ordner steht."""
    _prepare(tmp_path)
    (tmp_path / ".env").write_text("ALUCO_DATA_DIR=/srv/aluco\n")
    (tmp_path / ".env").chmod(0)
    done = _start(tmp_path, "")
    assert done.returncode == 1 and ".env ist für diesen Benutzer nicht lesbar" in done.stderr
    assert not (tmp_path / "backups").exists()
