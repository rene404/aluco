"""``scripts/restore.sh`` ohne Docker: ``docker`` ist eine Attrappe, die den Befehl aus
``as_root_in_dir`` hier im angegebenen Ordner ausführt. Eigentümer lassen sich so nicht prüfen
(kein root); ``chown`` schreibt darum nur mit."""

from __future__ import annotations

import io
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BASH = shutil.which("bash") or "/bin/bash"

# Im Container läuft GNU; auf dem Mac fehlen "mv -T" und "stat -c".
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="braucht GNU-Werkzeuge")

FAKE_DOCKER = """#!/bin/bash
echo "$*" | head -1 >>"$CALLS"
# Das Signal trifft das Skript, während der Befehl mit Erfolg endet.
args="$*"
signal() { [ -z "$SIGNAL" ] || [[ "$args" != *"$AT"* ]] || kill -"$SIGNAL" "$PPID"; }
if [ "$1" = compose ]; then
  case "$FAIL:$*" in
    up:*" up "* | stop:*" stop" | env:*--env-file*" config "*) exit 1 ;;
    old_env:*--env-file*) exit 0 ;;
    old_env:*" config "* | old_env:*" stop") exit 1 ;;
  esac
  signal
  exit 0
fi
[ "$1" = run ] || exit 0
while [ "$1" != --entrypoint ]; do
  [ "$1" = -v ] && dir=${2%:*}
  shift
done
cmd=$2
shift 3
cd "$dir" || exit 1
case "$FAIL:$*" in
  swap:*"mv -T"*) rm -rf .aluco-restore-*/* ;;
  lost:*"mv -T"*) rm .aluco-restore-*/data/aluco/aluco.db ;;
esac
"$cmd" "$@"
code=$?
signal
exit $code
"""


class Server:
    """Repo mit laufender Installation in einem Pfad mit Leerzeichen."""

    def __init__(self, tmp_path: Path, data_dir: str = "./data") -> None:
        self.repo = tmp_path / "mein server"
        self.calls = tmp_path / "calls"
        self.fakes = tmp_path / "bin"
        self.tmp = tmp_path
        (self.repo / "scripts").mkdir(parents=True)
        self.fakes.mkdir()
        self.calls.touch()
        for name in ("restore.sh", "lib.sh"):
            shutil.copy(ROOT / "scripts" / name, self.repo / "scripts")
        for name, text in (
            ("docker", FAKE_DOCKER),
            ("chown", '#!/bin/sh\necho "chown $*" >>"$CALLS"\n'),
            ("mountpoint", '#!/bin/sh\n[ "$FAIL" = mounted ]\n'),
        ):
            (self.fakes / name).write_text(text)
            (self.fakes / name).chmod(0o755)
        (self.fakes / "python").symlink_to(sys.executable)
        (self.repo / ".env").write_text(f"ALUCO_DATA_DIR={data_dir}\nSTAND=alt\n")
        self.data = (self.repo / data_dir).resolve()
        database(self.data / "aluco" / "aluco.db", "alt")

    def restore(
        self, archive: Path, fail: str = "", **extra: str
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{self.fakes}:{os.environ['PATH']}",
            "CALLS": str(self.calls),
            "FAIL": fail,
            **extra,
        }
        script = self.repo / "scripts" / "restore.sh"
        done = subprocess.run(  # noqa: S603 – eigenes Skript mit Attrappen
            [BASH, str(script), "--yes", str(archive)],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
        )
        leftovers = [*self.repo.glob(".env.neu-*"), *self.data.parent.glob(".aluco-restore-*")]
        assert leftovers == []
        return done

    @property
    def stopped(self) -> bool:
        return any(c.startswith("compose") and c.endswith(" stop") for c in self.calls_made)

    @property
    def calls_made(self) -> list[str]:
        return self.calls.read_text().splitlines()

    def old(self) -> list[Path]:
        return list(self.data.parent.glob("*.vor-restore-*"))


def database(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE stand (x)")
    db.execute("INSERT INTO stand VALUES (?)", (value,))
    db.commit()
    db.close()


def value(path: Path) -> str:
    db = sqlite3.connect(path)
    try:
        return str(db.execute("SELECT x FROM stand").fetchone()[0])
    finally:
        db.close()


def archive(
    tmp_path: Path,
    prefix: str = "./data",
    data_dir: str = "./data",
    extra: dict[str, bytes] | None = None,
    snapshot: bytes | None = None,
) -> Path:
    """Sicherung, wie ``backup.sh`` sie mit diesem Datenordner anlegt."""
    source = tmp_path / "snapshot.db"
    if snapshot is None:
        database(source, "gesichert")
        snapshot = source.read_bytes()
    files = {f"{prefix}/adguardhome/conf/a.yaml": b"x", ".env": b""}
    files[".env"] = f"ALUCO_DATA_DIR={data_dir}\nSTAND=gesichert\n".encode()
    if snapshot:
        files[f"{prefix}/aluco/backup-snapshot.db"] = snapshot
    files |= extra or {}
    path = tmp_path / "sicherung.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o600
            info.uid, info.gid = os.getuid(), os.getgid()  # fremde darf nur root anlegen
            tar.addfile(info, io.BytesIO(content))
    return path


def test_restore_replaces_data_and_settings(tmp_path: Path) -> None:
    server = Server(tmp_path)
    done = server.restore(archive(tmp_path))
    assert done.returncode == 0, done.stderr
    assert "Wiederhergestellt" in done.stdout and done.stderr == ""
    assert value(server.data / "aluco" / "aluco.db") == "gesichert"
    assert "STAND=gesichert" in (server.repo / ".env").read_text()
    assert (server.repo / ".env").stat().st_mode & 0o777 == 0o600
    [old] = [p for p in server.old() if p.is_dir()]
    assert value(old / "aluco" / "aluco.db") == "alt"
    [old_env] = server.repo.glob(".env.vor-restore-*")
    assert "STAND=alt" in old_env.read_text()


@pytest.mark.parametrize("folder_of_root", [False, True])
def test_restore_makes_the_database_writable_for_aluco(
    tmp_path: Path, folder_of_root: bool
) -> None:
    """Sicherungen bei gestopptem Aluco enthalten die Datenbank als root. Der Ordner gehört hier
    dem Testbenutzer; die Datenbank bekommt denselben Besitzer (als root: 10001)."""
    server = Server(tmp_path)
    if folder_of_root:
        (server.fakes / "stat").write_text("#!/bin/sh\necho 0:0\n")
        (server.fakes / "stat").chmod(0o755)
    assert server.restore(archive(tmp_path)).returncode == 0
    root = folder_of_root or os.getuid() == 0
    uid, gid = (10001, 10001) if root else (os.getuid(), os.getgid())
    assert f"chown {uid}:{gid} . aluco.db" in server.calls_made
    assert not [c for c in server.calls_made if c.startswith("chown -R")]


@pytest.mark.parametrize("slash", ["", "/"])
def test_restore_to_an_absolute_path_with_a_space(tmp_path: Path, slash: str) -> None:
    """``tar`` entfernt beim Sichern den führenden Schrägstrich."""
    target = f"{tmp_path}/platte 1/aluco"
    server = Server(tmp_path, target)
    done = server.restore(archive(tmp_path, target.lstrip("/"), target + slash))
    assert done.returncode == 0, done.stderr
    assert value(Path(target) / "aluco" / "aluco.db") == "gesichert"
    assert (Path(target) / "adguardhome/conf/a.yaml").exists()
    assert not (server.repo / target.lstrip("/")).exists()
    assert len(server.old()) == 1


def test_restore_uses_the_data_folder_of_the_restored_settings(tmp_path: Path) -> None:
    server = Server(tmp_path)
    target = f"{tmp_path}/platte/aluco"
    done = server.restore(archive(tmp_path, target.lstrip("/"), target))
    assert done.returncode == 0, done.stderr
    assert value(Path(target) / "aluco" / "aluco.db") == "gesichert"
    assert value(server.data / "aluco" / "aluco.db") == "alt"
    assert "./data bleibt unverändert" in done.stderr


def test_restore_drops_the_live_database_of_older_archives(tmp_path: Path) -> None:
    """Mit Schrägstrich am Ende von ``ALUCO_DATA_DIR`` lag früher auch die laufende Datenbank im
    Archiv. Ihr ``-wal`` darf nicht auf die gesicherte Kopie angewendet werden."""
    live = {f"./data/aluco/aluco.db{s}": b"alt" for s in ("", "-wal", "-shm")}
    server = Server(tmp_path)
    assert server.restore(archive(tmp_path, extra=live)).returncode == 0
    assert sorted(p.name for p in (server.data / "aluco").iterdir()) == ["aluco.db"]
    assert value(server.data / "aluco" / "aluco.db") == "gesichert"


REFUSED = {
    "cut": "nicht lesbar oder unvollständig",
    "no_db": "keine Aluco-Datenbank im Archiv",
    "empty_db": "beschädigt oder leer",
    "bad_db": "beschädigt oder leer",
    "unsafe": "unsichere Pfade",
    "quoted_dir": "ohne Anführungszeichen",
    "dir_with_comment": "ohne Anführungszeichen",
}


@pytest.mark.parametrize("case", REFUSED)
def test_a_bad_archive_is_refused_while_everything_runs(tmp_path: Path, case: str) -> None:
    server = Server(tmp_path)
    if case == "cut":
        path = archive(tmp_path, extra={"./data/pad": os.urandom(100_000)})
        path.write_bytes(path.read_bytes()[:-50_000])
    elif case == "no_db":
        path = archive(tmp_path, snapshot=b"")
    elif case == "empty_db":
        sqlite3.connect(tmp_path / "leer.db").execute("VACUUM").connection.close()
        path = archive(tmp_path, snapshot=(tmp_path / "leer.db").read_bytes() or b"\n")
    elif case == "bad_db":
        path = archive(tmp_path, snapshot=os.urandom(8192))
    elif case == "unsafe":
        path = archive(tmp_path, extra={"../draussen": b"x"})
    elif case == "quoted_dir":
        path = archive(tmp_path, data_dir='"/srv/aluco"')
    else:
        path = archive(tmp_path, data_dir="/srv/aluco # Platte")
    done = server.restore(path)
    assert done.returncode != 0 and REFUSED[case] in done.stderr
    assert "Dienste wurden nicht gestoppt" in done.stderr
    assert "Wiederhergestellt" not in done.stdout
    assert not server.stopped
    assert server.old() == []
    assert value(server.data / "aluco" / "aluco.db") == "alt"
    assert "STAND=alt" in (server.repo / ".env").read_text()


@pytest.mark.parametrize("fail", ["stop", "swap"])
def test_a_failure_while_switching_keeps_the_old_data_in_place(tmp_path: Path, fail: str) -> None:
    server = Server(tmp_path)
    done = server.restore(archive(tmp_path), fail)
    assert done.returncode != 0 and "Wiederhergestellt" not in done.stdout
    assert "teilweise gestoppt" in done.stderr
    assert "unverändert an ihrem Platz" in done.stderr
    assert "docker compose up -d" in done.stderr
    assert server.old() == []
    assert value(server.data / "aluco" / "aluco.db") == "alt"
    assert "STAND=alt" in (server.repo / ".env").read_text()


def test_wrong_settings_in_the_archive_are_refused_while_everything_runs(tmp_path: Path) -> None:
    server = Server(tmp_path)
    done = server.restore(archive(tmp_path), "env")
    assert done.returncode != 0 and "Einstellungen (.env) in der Sicherung" in done.stderr
    assert not server.stopped and server.old() == []


def test_restore_works_when_the_current_settings_are_wrong(tmp_path: Path) -> None:
    server = Server(tmp_path)
    done = server.restore(archive(tmp_path), "old_env")
    assert done.returncode == 0, done.stderr
    assert "STAND=gesichert" in (server.repo / ".env").read_text()


@pytest.mark.skipif(os.getuid() == 0, reason="root darf alles lesen")
def test_unreadable_settings_are_an_error_while_everything_runs(tmp_path: Path) -> None:
    server = Server(tmp_path)
    (server.repo / ".env").chmod(0)
    done = server.restore(archive(tmp_path))
    assert done.returncode == 1 and ".env ist für diesen Benutzer nicht lesbar" in done.stderr
    assert "Dienste wurden nicht gestoppt" in done.stderr
    assert server.calls_made == []  # auch kein "docker compose stop"
    assert server.old() == [] and list(server.repo.glob(".env.vor-restore-*")) == []
    assert value(server.data / "aluco" / "aluco.db") == "alt"


def test_restore_works_without_current_settings(tmp_path: Path) -> None:
    server = Server(tmp_path)
    (server.repo / ".env").unlink()
    done = server.restore(archive(tmp_path))
    assert done.returncode == 0, done.stderr
    assert "STAND=gesichert" in (server.repo / ".env").read_text()
    assert list(server.repo.glob(".env.vor-restore-*")) == []


def test_a_failed_start_names_the_previous_data(tmp_path: Path) -> None:
    server = Server(tmp_path)
    done = server.restore(archive(tmp_path), "up")
    assert done.returncode != 0 and "Wiederhergestellt" not in done.stdout
    [old] = [p for p in server.old() if p.is_dir()]
    assert "nicht alle Dienste gestartet" in done.stderr
    assert f"Bisherige Daten: {old}" in done.stderr
    assert "docker compose up -d" in done.stderr


@pytest.mark.parametrize("name", ["INT", "TERM", "HUP"])
@pytest.mark.parametrize(
    ("at", "message", "data"),
    [
        ("tar -xzpf", "Dienste wurden nicht gestoppt", "alt"),
        (" stop", "unverändert an ihrem Platz", "alt"),
        ("mv -T", "am besten erneut zurückspielen", "gesichert"),
        (" up ", "nicht alle Dienste gestartet", "gesichert"),
    ],
)
def test_an_interruption_is_never_silent(
    tmp_path: Path, name: str, at: str, message: str, data: str
) -> None:
    server = Server(tmp_path)
    done = server.restore(archive(tmp_path), SIGNAL=name, AT=at)
    assert done.returncode == 128 + signal.Signals[f"SIG{name}"]
    assert message in done.stderr and "Wiederhergestellt" not in done.stdout
    assert value(server.data / "aluco" / "aluco.db") == data
    if data == "gesichert":
        [old] = [p for p in server.old() if p.is_dir()]
        assert f"Bisherige Daten: {old}" in done.stderr


def test_an_interruption_on_a_new_server_does_not_mention_previous_data(tmp_path: Path) -> None:
    server = Server(tmp_path)
    shutil.rmtree(server.data)
    done = server.restore(archive(tmp_path), SIGNAL="INT", AT="mv -T")
    assert "am besten erneut zurückspielen" in done.stderr
    assert "isherige" not in done.stderr


def test_a_mounted_data_folder_is_refused_while_everything_runs(tmp_path: Path) -> None:
    server = Server(tmp_path)
    done = server.restore(archive(tmp_path), "mounted")
    assert done.returncode != 0 and "eingehängtes Laufwerk" in done.stderr
    assert not server.stopped


def test_no_success_when_the_database_is_missing_afterwards(tmp_path: Path) -> None:
    server = Server(tmp_path)
    done = server.restore(archive(tmp_path), "lost")
    assert done.returncode != 0 and "Wiederhergestellt" not in done.stdout
    [old] = [p for p in server.old() if p.is_dir()]
    assert f"Bisherige Daten: {old}" in done.stderr


@pytest.mark.parametrize("link", ["aluco/backup-snapshot.db", "aluco"])
def test_a_link_instead_of_the_database_is_refused(tmp_path: Path, link: str) -> None:
    """Sonst bekäme eine Datei außerhalb des Datenordners einen neuen Eigentümer."""
    server = Server(tmp_path)
    path = archive(tmp_path)
    outside = tmp_path / "fremd"
    database(outside / "backup-snapshot.db", "fremd")
    target = outside / "backup-snapshot.db" if link.endswith(".db") else outside
    with tarfile.open(path) as tar:
        members = [(m, tar.extractfile(m).read()) for m in tar.getmembers()]  # type: ignore[union-attr]
    with tarfile.open(path, "w:gz") as tar:
        for member, content in members:
            tar.addfile(member, io.BytesIO(content))
        if link == "aluco":  # erst die Datei wieder weg: der Ordner selbst wird zum Link
            tar.addfile(tarfile.TarInfo("./data/aluco"))
        info = tarfile.TarInfo(f"./data/{link}")
        info.type, info.linkname = tarfile.SYMTYPE, str(target)
        info.uid, info.gid = os.getuid(), os.getgid()
        tar.addfile(info)
    done = server.restore(path)
    assert done.returncode != 0 and "Dienste wurden nicht gestoppt" in done.stderr
    assert not [c for c in server.calls_made if c.startswith("chown")]


def test_the_previous_override_file_is_kept(tmp_path: Path) -> None:
    server = Server(tmp_path)
    (server.repo / "compose.override.yaml").write_text("alt")
    done = server.restore(archive(tmp_path, extra={"compose.override.yaml": b"neu"}))
    assert done.returncode == 0, done.stderr
    assert (server.repo / "compose.override.yaml").read_text() == "neu"
    [old] = server.repo.glob("compose.override.yaml.vor-restore-*")
    assert old.read_text() == "alt"


def test_a_data_folder_from_the_environment_is_mentioned(tmp_path: Path) -> None:
    server = Server(tmp_path)
    done = server.restore(archive(tmp_path), ALUCO_DATA_DIR="./data")
    assert done.returncode == 0 and "kommt aus der Umgebung" in done.stderr
    assert all("--init" in c for c in server.calls_made if c.startswith("run "))
