"""``scripts/backup.sh`` ohne Docker: ``docker`` ist eine Attrappe, die den Befehl aus
``as_root_in_container`` hier ausführt. Gepackt wird mit dem echten ``tar``."""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BASH = shutil.which("bash") or "/bin/bash"

# "docker run … --entrypoint <Befehl> aluco:local <Argumente>" → "<Befehl> <Argumente>"
FAKE_DOCKER = """#!/bin/sh
[ "$1" = run ] || exit 0
while [ "$1" != --entrypoint ]; do shift; done
cmd=$2
shift 3
exec "$cmd" "$@"
"""


def _backup(tmp_path: Path, data_dir: str) -> set[str]:
    """Sichert einen Datenordner mit Beispieldateien. Liefert die Namen im Archiv ab ``data/``."""
    scripts, fakes = tmp_path / "scripts", tmp_path / "bin"
    scripts.mkdir()
    fakes.mkdir()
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

    env = {"PATH": f"{fakes}:{os.environ['PATH']}", "ALUCO_DATA_DIR": data_dir}
    done = subprocess.run(  # noqa: S603 – eigenes Skript mit Attrappe
        [BASH, str(scripts / "backup.sh")], env=env, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    [archive] = (tmp_path / "backups").iterdir()
    with tarfile.open(archive) as tar:
        names = [m.name for m in tar.getmembers() if m.isfile()]
    return {name[name.index("data/") + len("data/") :] for name in names}


@pytest.mark.parametrize("absolute", [False, True])
def test_backup_leaves_out_what_is_downloaded_again(tmp_path: Path, absolute: bool) -> None:
    """Die Listen ändern sich beim Laden. ``tar`` bräche dann ab, und mit ihm Sicherung und
    Update."""
    names = _backup(tmp_path, str(tmp_path / "data") if absolute else "./data")
    assert names == {
        "aluco/backup-snapshot.db",
        "aluco/firewall.lock",
        "aluco/nrd-notizen.txt",
        "netalertx/config/app.conf",
        "adguardhome/work/nrd/liste.txt",
    }
