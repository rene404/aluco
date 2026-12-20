"""Das Agent-Skript selbst (#113): ohne lokale Freigabe keine Verbindungen/Datenmenge.

osquery, nettop und curl werden durch kleine Skripte ersetzt, die ihre Aufrufe protokollieren.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "agent" / "aluco-agent.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash fehlt")


def _tool(path: Path, body: str) -> None:
    path.write_text("#!/bin/bash\n" + body)
    path.chmod(0o755)


def run_agent(tmp_path: Path, conf_extra: str = "") -> tuple[dict, str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    sent = tmp_path / "sent.json"
    _tool(bin_dir / "osqueryi", f'echo "osquery $*" >> "{log}"\necho "[]"\n')
    _tool(bin_dir / "nettop", f'echo "nettop $*" >> "{log}"\necho "time,,bytes_in,bytes_out,"\n')
    # curl: Bericht aus "--data-binary @Datei" sichern, stdin (Token) verwerfen.
    _tool(
        bin_dir / "curl",
        "cat > /dev/null\n"
        'prev=""; for a in "$@"; do\n'
        f'  [[ "$prev" == "--data-binary" ]] && cp "${{a#@}}" "{sent}"\n'
        '  prev="$a"\ndone\n',
    )
    conf = tmp_path / "agent.conf"
    conf.write_text(f"ALUCO_URL=http://192.0.2.2:8088\nALUCO_TOKEN={'t' * 30}\n{conf_extra}")
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "ALUCO_AGENT_CONF": str(conf),
        "ALUCO_OSQUERY": str(bin_dir / "osqueryi"),
        "TMPDIR": str(tmp_path),
    }
    bash = shutil.which("bash") or "bash"
    subprocess.run(  # noqa: S603 – festes Skript aus dem Repo
        [bash, str(AGENT)], env=env, check=True, capture_output=True, timeout=30
    )
    return json.loads(sent.read_text()), log.read_text(), str(conf)


def test_without_consent_nothing_about_traffic_is_collected(tmp_path: Path) -> None:
    report, calls, _ = run_agent(tmp_path)
    assert report["agent_version"] == "4"
    assert "connections" not in report and "traffic" not in report
    assert "process_open_sockets" not in calls
    assert "nettop" not in calls
    assert "listening_ports" in calls  # der Rest läuft wie gewohnt


def test_with_consent_traffic_is_collected(tmp_path: Path) -> None:
    report, calls, _ = run_agent(tmp_path, "ALUCO_TRAFFIC=1\n")
    assert report["connections"] == [] and report["traffic"] == []
    assert "process_open_sockets" in calls
    assert "nettop" in calls


def test_installer_writes_consent_only_with_flag() -> None:
    script = (ROOT / "agent" / "install.sh").read_text()
    assert '"--traffic"' in script
    assert 'TRAFFIC_LINE="ALUCO_TRAFFIC=1"' in script
