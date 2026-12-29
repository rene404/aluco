"""Laptop-Agent (osquery): Berichte prüfen, mit Bekanntem vergleichen, Vorfälle ableiten.

Der Agent (``agent/aluco-agent.sh``) schickt alle paar Minuten die Ergebnisse fester,
nur lesender osquery-Abfragen. Aluco merkt sich offene Ports, Autostart-Einträge und
Anmeldungen pro Gerät; Neues nach dem ersten Bericht wird ein Vorfall. Dazu werden die
Sicherheitsgrundlagen geprüft (Firewall, FileVault, Gatekeeper, SIP).

Gegen Fehlalarme bei offenen Ports (#57): Ports werden in den ersten Stunden nach dem ersten
Bericht nur gelernt (Systemdienste öffnen nicht alle sofort einen Port), Zufallsports von
macOS-Systemprogrammen nicht gemeldet, solange SIP an ist, und eine Ausnahmeliste greift.

Nur für eigene, als „bekannt“ eingestufte Geräte (``policy.allows``): Firmengeräte, Gäste
und nicht eingestufte Geräte können keinen Agenten haben.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any

from aluco.config import NO_NAME, NO_PROCESS, PROCESS_GONE, AgentSettings, plain_ip
from aluco.doh import bypass_kind
from aluco.i18n import _
from aluco.incidents import IncidentService
from aluco.model import (
    Device,
    Event,
    EventKind,
    Finding,
    IncidentStatus,
    Severity,
    clean_text,
    normalize_mac,
    utcnow,
)
from aluco.policy import Action, allows

AGENT_SECTIONS = (
    "system", "os", "listening_ports", "autostart", "logged_in_users",
    "firewall", "filevault", "gatekeeper", "sip", "connections", "traffic",
)  # fmt: skip
MAX_ROWS = 500  # pro Abschnitt
# Verbindungen und Datenmenge (#75): ein Browser hat schnell Hunderte offene Verbindungen.
MAX_ROWS_SECTION = {"connections": 2000, "traffic": 2000}
MB = 1024 * 1024
# Längere Lücke zwischen zwei Berichten → Zählerstand nur als neuer Ausgangspunkt
MAX_TRAFFIC_GAP = timedelta(minutes=30)
# DNS-Umgehung (#82) zählt nur im Heimnetz. Nach dem Weggehen kann die Firewall einen Laptop noch
# so lange in ihrer ARP-Tabelle führen; eine Sichtung belegt darum nur die Zeit davor.
SIGHTING_LAG = timedelta(minutes=20)
# Größere Lücke zwischen zwei Sichtungen: Der Laptop war dazwischen womöglich unterwegs.
HOME_GAP = timedelta(minutes=30)
MAX_VALUE = 500  # Zeichen pro Wert
PROTOCOLS = {"6": "tcp", "17": "udp"}
DYNAMIC_PORTS = 49152  # IANA: ab hier vergibt das System Ports zufällig
# Von SIP geschützte Ordner: Programme darin kann ohne SIP-Abschaltung niemand ersetzen.
SYSTEM_PATHS = ("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/")

POSTURE_CHECKS: dict[str, tuple[str, Severity, str]] = {
    # Schlüssel: (Anzeigename, Schwere wenn aus, Erklärung)
    "firewall": ("Firewall", Severity.MEDIUM, "Die macOS-Firewall ist ausgeschaltet."),
    "filevault": ("FileVault", Severity.HIGH, "Die Festplatte ist nicht verschlüsselt."),
    "gatekeeper": ("Gatekeeper", Severity.HIGH, "Gatekeeper prüft Programme nicht mehr."),
    "sip": ("Systemintegritätsschutz", Severity.HIGH, "SIP ist ausgeschaltet."),
}


class AgentError(ValueError):
    """Bericht ungültig (Format, Größe)."""


def new_token() -> tuple[str, str]:
    """(Token für den Agenten, Hash für die Datenbank). Das Token wird nie gespeichert."""
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# --- Bericht prüfen ---------------------------------------------------------------


def agent_version(raw: Any) -> str | None:
    """Versionsangabe des Agents ("4"), bereinigt; fehlt sie, ``None``."""
    value = raw.get("agent_version") if isinstance(raw, dict) else None
    if not isinstance(value, str | int):
        return None
    return clean_text(str(value), 10) or None


def collects_without_consent(version: object) -> bool:
    """Agent v2 erhebt Verbindungen und Datenmenge ohne lokale Freigabe (#113)."""
    return version == "2"


def validate_report(raw: Any) -> dict[str, list[dict[str, str]]]:
    """Nur bekannte Abschnitte; Listen von Zeilen mit kurzen, bereinigten Textwerten."""
    if not isinstance(raw, dict):
        raise AgentError("Bericht muss ein JSON-Objekt sein")
    out: dict[str, list[dict[str, str]]] = {}
    for section in AGENT_SECTIONS:
        rows = raw.get(section, [])
        if not isinstance(rows, list):
            raise AgentError(f"Abschnitt {section} muss eine Liste sein")
        limit = MAX_ROWS_SECTION.get(section, MAX_ROWS)
        if len(rows) > limit:
            raise AgentError(f"Abschnitt {section}: mehr als {limit} Zeilen")
        clean_rows = []
        for row in rows:
            if not isinstance(row, dict):
                raise AgentError(f"Abschnitt {section}: Zeilen müssen Objekte sein")
            clean_rows.append(
                {
                    str(k)[:64]: clean_text(str(v), MAX_VALUE) or ""
                    for k, v in row.items()
                    if v is not None and isinstance(v, str | int | float | bool)
                }
            )
        out[section] = clean_rows
    return out


# --- Auswerten --------------------------------------------------------------------


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.split("%")[0]).is_loopback
    except ValueError:
        return False


def _short(path: str) -> str:
    """Programmpfad kürzen, Benutzernamen entfernen: /Users/anna/x → ~/x."""
    return re.sub(r"^/Users/[^/]+", "~", path)


def ports(report: dict[str, list[dict[str, str]]]) -> dict[str, dict[str, str]]:
    out = {}
    for r in report["listening_ports"]:
        if not r.get("port") or r.get("port") == "0" or _is_loopback(r.get("address", "")):
            continue
        proto = PROTOCOLS.get(r.get("protocol", ""), r.get("protocol", "?"))
        pid = r.get("pid", "")
        no_process = not r.get("name") and _no_process(pid)
        program = r.get("name") or _short(r.get("path", "")) or _missing_program(pid)
        port = r["port"]
        if port.isdigit() and int(port) >= DYNAMIC_PORTS:
            # Zufällige Ports (Browser, AirPlay …) pro Programm zusammenfassen – sonst wäre
            # jeder neue Zufallsport ein Fehlalarm.
            port = "dynamisch"
        out[f"{port}/{proto} {program}"] = {
            "port": port,
            "protocol": proto,
            "program": program,
            "path": _short(r.get("path", "")),
            "address": r.get("address", ""),
            **({"no_process": "true"} if no_process else {}),
        }
    return out


def _no_process(pid: str) -> bool:
    """Prozess-ID 0 oder -1: Der Socket gehört keinem Prozess (z. B. dem macOS-Kern)."""
    return pid.lstrip("-").isdigit() and int(pid) <= 0


def _missing_program(pid: str) -> str:
    """Platzhalter, wenn osquery den Prozess nicht kennt (#88)."""
    if not pid:
        return NO_NAME  # Agent vor Version 4: keine Prozess-ID im Bericht
    return NO_PROCESS if _no_process(pid) else PROCESS_GONE


def autostart(report: dict[str, list[dict[str, str]]]) -> dict[str, dict[str, str]]:
    out = {}
    for r in report["autostart"]:
        path = r.get("path", "")
        if path.startswith("/System/"):
            continue  # Teil von macOS
        key = r.get("label") or _short(path)
        if not key:
            continue
        out[key] = {
            "label": r.get("label", ""),
            "path": _short(path),
            "program": _short(r.get("program") or r.get("program_arguments", "").split(" ")[0]),
        }
    return out


def logins(report: dict[str, list[dict[str, str]]]) -> dict[str, dict[str, str]]:
    out = {}
    for r in report["logged_in_users"]:
        user = r.get("user", "")
        if not user or r.get("type") not in {"user", "login", ""}:
            continue
        host = r.get("host", "")
        remote = bool(host) and host not in {"localhost", "console"} and not _is_loopback(host)
        out[f"{user}@{host or 'lokal'}"] = {
            "user": user,
            "host": host,
            "remote": "true" if remote else "false",
        }
    return out


def posture(report: dict[str, list[dict[str, str]]]) -> dict[str, bool | None]:
    """True = an, False = aus, None = unbekannt (Tabelle fehlt auf diesem System)."""

    def flag(section: str, column: str) -> bool | None:
        rows = report[section]
        if not rows:
            return None
        values = [r.get(column, "") for r in rows]
        return any(v not in {"", "0"} for v in values)

    return {
        "firewall": flag("firewall", "global_state"),
        "filevault": flag("filevault", "encrypted"),
        "gatekeeper": flag("gatekeeper", "assessments_enabled"),
        "sip": flag("sip", "enabled"),
    }


def _skip_remote(address: str) -> bool:
    """Ziele ohne Aussagekraft: Loopback, link-lokal, Multicast, unbestimmt."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return True
    return ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified


def connections(report: dict[str, list[dict[str, str]]]) -> set[tuple[str, str, int, str]]:
    """(Programm, Ziel-IP, Port, Protokoll) der bestehenden ausgehenden Verbindungen."""
    out = set()
    for r in report["connections"]:
        port = r.get("remote_port", "")
        remote = r.get("remote_address", "")
        if not port.isdigit() or port == "0" or _skip_remote(remote):
            continue
        proto = PROTOCOLS.get(r.get("protocol", ""), r.get("protocol", "?"))
        program = r.get("name") or "unbekannt"
        out.add((program, str(ipaddress.ip_address(remote.split("%")[0])), int(port), proto))
    return out


def traffic(report: dict[str, list[dict[str, str]]]) -> dict[str, tuple[str, int, int]]:
    """nettop-Zähler je Prozess: ``"name.pid"`` → (Programm, Bytes ein, Bytes aus).

    Die Zähler laufen seit Prozessstart; die Menge zwischen zwei Berichten ergibt sich aus der
    Differenz (siehe :func:`traffic_delta`)."""
    out = {}
    for r in report["traffic"]:
        program, pid = r.get("name", ""), r.get("pid", "")
        b_in, b_out = r.get("bytes_in", ""), r.get("bytes_out", "")
        if not program or not pid.isdigit() or not b_in.isdigit() or not b_out.isdigit():
            continue
        out[f"{program}.{pid}"] = (program, int(b_in), int(b_out))
    return out


def traffic_delta(
    current: dict[str, tuple[str, int, int]], previous: dict[str, list[int]]
) -> dict[str, tuple[int, int]]:
    """Bytes (ein, aus) pro Programm seit dem letzten Bericht.

    Prozess schon bekannt → Differenz; neuer Prozess (oder Zähler kleiner, z. B. PID nach
    Neustart wiederverwendet) → alles seit Prozessstart, denn er lief erst seit dem letzten
    Bericht."""
    out: dict[str, tuple[int, int]] = {}
    for key, (program, b_in, b_out) in current.items():
        before = previous.get(key)
        if before is not None and b_in >= before[0] and b_out >= before[1]:
            d_in, d_out = b_in - before[0], b_out - before[1]
        else:
            d_in, d_out = b_in, b_out
        if d_in or d_out:
            total = out.get(program, (0, 0))
            out[program] = (total[0] + d_in, total[1] + d_out)
    return out


@dataclass
class ReportResult:
    device: Device
    learn_only: bool
    new_items: list[str] = field(default_factory=list)
    incidents: int = 0
    posture: dict[str, bool | None] = field(default_factory=dict)


def quiet_port(data: dict[str, str], settings: AgentSettings, sip_on: bool | None) -> bool:
    """Neuer Port, der nur gelernt und nicht gemeldet wird (#57)."""
    key = " ".join(f"{data['port']}/{data['protocol']} {data['program']}".split()).casefold()
    program = " ".join(data["program"].split()).casefold()
    if key in settings.port_allow or program in settings.port_allow:
        return True
    # Zufallsport eines Systemprogramms oder ohne Prozess (Kern-Socket, #88): Mit SIP kann
    # dort kein Programm des Benutzers liegen – ein solches hätte Pfad und Prozess-ID.
    system = data.get("path", "").startswith(SYSTEM_PATHS) or data.get("no_process") == "true"
    return sip_on is True and data["port"] == "dynamisch" and system


def process_report(
    store: Any,
    agent_mac: str,
    raw: Any,
    now: datetime | None = None,
    settings: AgentSettings | None = None,
    source: str | None = None,
) -> ReportResult:
    """Bericht übernehmen – in einer Transaktion. Erster Bericht = nur lernen; neue Ports
    werden ``settings.learn_hours`` lang ab dem ersten Bericht nur gelernt. ``source``: Adresse,
    von der der Bericht kam."""
    now = now or utcnow()
    settings = settings or AgentSettings()
    report = validate_report(raw)
    mac = normalize_mac(agent_mac)
    service = IncidentService(store)
    with store.transaction():
        device = store.device(mac)
        if device is None or not allows(device, Action.AGENT):
            raise AgentError("Gerät unbekannt oder nicht als „bekannt“ eingestuft – kein Agent")
        agent = store.agent(mac)
        # Jede Art (Ports, Autostart, Anmeldungen) wird gelernt, bis ein Bericht davon
        # mindestens einen Eintrag enthält – leere oder halbe Berichte (osquery noch ohne
        # Rechte) beenden das Lernen nicht für alle Arten.
        learned: dict[str, datetime] = dict(agent["learned"]) if agent else {}
        result = ReportResult(device=device, learn_only=not learned)
        port_since = learned.get("port")
        learn_ports = port_since is None or now < port_since + timedelta(hours=settings.learn_hours)
        state = posture(report)

        groups = [
            ("port", ports(report), Severity.MEDIUM, _("Neuer offener Port")),
            ("autostart", autostart(report), Severity.MEDIUM, _("Neuer Autostart-Eintrag")),
            ("login", logins(report), Severity.MEDIUM, _("Neue Anmeldung")),
        ]
        for kind, items, severity, label in groups:
            learn_kind = kind not in learned
            if learn_kind and items:
                learned[kind] = now
            for key, data in items.items():
                is_new = store.upsert_host_item(mac, kind, key, data, now)
                if not is_new or learn_kind:
                    continue
                if kind == "port" and (learn_ports or quiet_port(data, settings, state["sip"])):
                    continue
                if kind == "login" and data["remote"] != "true":
                    continue  # lokale Anmeldungen sind normal
                result.new_items.append(f"{label}: {key}")
                finding = Finding(
                    rule=f"agent_{kind}",
                    severity=severity,
                    title=f"{device.label}: {label} – {key}",
                    device_mac=mac,
                    key=key,
                    details={"kind": kind, "item": key, **data},
                )
                _ingest(store, service, finding, now, result)

        if settings.traffic:
            direct = device.ip is not None and plain_ip(source) == plain_ip(device.ip)
            _process_traffic(store, service, device, report, learned, settings, now, result, direct)

        result.posture = state
        for check, on in state.items():
            name, severity, text = POSTURE_CHECKS[check]
            finding = Finding(
                rule="agent_posture",
                severity=severity,
                title=_("{label}: {name} ist aus", label=device.label, name=_(name)),
                device_mac=mac,
                key=check,
                details={"check": check, "name": name, "text": text},
            )
            if on is False:
                _ingest(store, service, finding, now, result)
            elif on is True:
                _auto_resolve(store, service, finding, now)

        system = report["system"][0] if report["system"] else {}
        os_row = report["os"][0] if report["os"] else {}
        os_text = " ".join(filter(None, [os_row.get("name"), os_row.get("version")])) or None
        store.update_agent_report(
            mac, now, system.get("hostname"), os_text, state, agent_version(raw)
        )
        store.set_agent_learned(mac, learned)
        # nur "online", nicht "zuletzt gesehen": das bleibt die letzte Sichtung im Netz
        # (NetAlertX) – sonst ordnet die DNS-Auswertung einem abwesenden Laptop die Anfragen
        # eines neuen IP-Inhabers zu (DHCP).
        store.save_device(replace(device, online=True))
    return result


def _process_traffic(
    store: Any,
    service: IncidentService,
    device: Device,
    report: dict[str, list[dict[str, str]]],
    learned: dict[str, datetime],
    settings: AgentSettings,
    now: datetime,
    result: ReportResult,
    direct: bool,
) -> None:
    """Verbindungen und Datenmenge übernehmen (#75); viel Upload eines Programms → Vorfall."""
    mac = device.mac
    bypasses = []
    for program, remote, port, proto in sorted(connections(report)):
        is_new = store.record_connection(mac, program, remote, port, proto, now)
        kind = bypass_kind(remote, port, proto, settings.doh_extra)
        if kind is not None:
            bypasses.append(Bypass(program, kind, remote, port, proto, is_new, now))
    saved = store.agent_counters(mac)
    waiting = _check_bypasses(store, service, device, bypasses, saved, direct, now, result)

    current = traffic(report)
    if not current:  # nettop fehlt oder Bericht ohne Zähler – Stand nicht verwerfen
        store.set_agent_counters(mac, {**saved, "bypass": waiting})
        return
    store.set_agent_counters(
        mac,
        {
            "at": now.isoformat(),
            "procs": {k: [v[1], v[2]] for k, v in current.items()},
            "bypass": waiting,
        },
    )
    try:
        previous_at = datetime.fromisoformat(str(saved.get("at")))
    except ValueError:
        previous_at = None
    learned.setdefault("traffic", now)  # Beginn der Lernphase für Upload-Vorfälle
    if previous_at is None or not timedelta(0) < now - previous_at <= MAX_TRAFFIC_GAP:
        # Kein (frischer) Vergleichsstand – nach Pause, Neustart des Schalters oder Ausfall
        # würde sonst die Menge vieler Stunden einer einzigen zugeschlagen (Fehlalarm).
        return
    alert = now >= learned["traffic"] + timedelta(hours=settings.learn_hours)
    limit = settings.upload_mb * MB
    for program, (d_in, d_out) in traffic_delta(current, saved.get("procs", {})).items():
        _total_in, total_out = store.add_traffic(mac, now, program, d_in, d_out)
        # nur beim Überschreiten melden, nicht bei jedem weiteren Bericht derselben Stunde
        if not alert or not total_out - d_out <= limit < total_out:
            continue
        if " ".join(program.split()).casefold() in settings.upload_allow:
            continue
        mb = round(total_out / MB)
        result.new_items.append(f"{_('Viel Upload')}: {program}")
        finding = Finding(
            rule="agent_upload",
            severity=Severity.MEDIUM,
            title=_(
                "{label}: {program} hat {mb} MB in einer Stunde hochgeladen",
                label=device.label,
                program=program,
                mb=mb,
            ),
            device_mac=mac,
            key=program,
            details={"program": program, "upload_mb": str(mb), "limit_mb": str(settings.upload_mb)},
        )
        _ingest(store, service, finding, now, result)


@dataclass(frozen=True, slots=True)
class Bypass:
    """Eine Verbindung an AdGuard vorbei, gemessen zum Zeitpunkt ``at``."""

    program: str
    kind: str
    remote: str
    port: int
    protocol: str
    is_new: bool
    at: datetime

    @property
    def target(self) -> tuple[str, str, int, str]:
        return self.program, self.remote, self.port, self.protocol


def _check_bypasses(
    store: Any,
    service: IncidentService,
    device: Device,
    found: list[Bypass],
    saved: dict[str, Any],
    direct: bool,
    now: datetime,
    result: ReportResult,
) -> dict[str, Any]:
    """Umgehungen nur melden, wenn der Laptop beim Messen nachweislich im Heimnetz war –
    unterwegs ist ein anderer DNS-Server normal. ``device.online`` belegt das nicht: Das hält
    der Agent auch von unterwegs aufrecht.

    Kam der Bericht von der Heimadresse des Laptops (``direct``), ist es belegt. Sonst, z. B. über
    ein VPN, entscheiden die Sichtungen im Netz: Sie müssen vor und nach der Messung ohne größere
    Lücke liegen. So lange bleibt die Verbindung vorgemerkt; Rückgabe ist der neue Merkstand."""
    if direct:
        # Vorgemerktes verfällt, auch wenn die Sichtungen es schon belegen: Wer unterwegs ein VPN
        # nutzt und zu Hause nicht, bekäme sonst nach jedem kurzen Ausflug einen Fehlalarm.
        for b in found:
            _dns_bypass(store, service, device, b, now, result)
        return {}
    seen = min(device.last_seen, now)
    waiting, last = _waiting(saved)
    if last is None or seen - last > HOME_GAP:
        waiting = []  # dazwischen womöglich unterwegs
    for b in waiting:
        if b.at <= seen - SIGHTING_LAG:
            _dns_bypass(store, service, device, b, now, result)
    waiting = [b for b in waiting if b.at > seen - SIGHTING_LAG]
    if now - seen <= HOME_GAP:
        known = {b.target for b in waiting}  # der erste Zeitpunkt zählt
        waiting += [
            b
            for b in found
            if b.target not in known and _is_news(store, _bypass_finding(device, b), b)
        ]
    if not waiting:
        return {}
    rows = [
        [b.program, b.kind, b.remote, b.port, b.protocol, b.is_new, b.at.isoformat()]
        for b in waiting
    ]
    return {"seen": seen.isoformat(), "rows": rows}


def _waiting(saved: dict[str, Any]) -> tuple[list[Bypass], datetime | None]:
    state = saved.get("bypass") or {}
    try:
        rows = [Bypass(*row[:-1], datetime.fromisoformat(row[-1])) for row in state["rows"]]
        return rows, datetime.fromisoformat(state["seen"])
    except (KeyError, TypeError, ValueError):
        return [], None


def _bypass_finding(device: Device, b: Bypass) -> Finding:
    program, kind, remote, port = b.program, b.kind, b.remote, b.port
    return Finding(
        rule="agent_dns_bypass",
        severity=Severity.MEDIUM,
        title=_(
            "{label}: {program} umgeht AdGuard ({kind} zu {remote})",
            label=device.label,
            program=program,
            kind=kind,
            remote=remote,
        ),
        device_mac=device.mac,
        key=f"{kind} {program}",
        details={"program": program, "kind": kind, "remote": remote, "port": str(port)},
    )


def _is_news(store: Any, finding: Finding, b: Bypass) -> bool:
    """Bestehende Verbindung nur beim ersten Mal melden; ein neues Ziel zählt und öffnet einen
    erledigten Vorfall wieder, wenn es erst nach dem Erledigen auftauchte – auch zuerst in einem
    Bericht ohne Beleg für das Heimnetz. Ein ignorierter Vorfall bleibt ignoriert."""
    incident = store.incident_by_fingerprint(finding.fingerprint)
    if incident is None or incident.status is not IncidentStatus.RESOLVED:
        return incident is None or b.is_new
    first = store.connection_first_seen(finding.device_mac, *b.target)
    return first is not None and first > incident.updated_at


def _dns_bypass(
    store: Any,
    service: IncidentService,
    device: Device,
    b: Bypass,
    now: datetime,
    result: ReportResult,
) -> None:
    """#82: Programm löst Namen an AdGuard vorbei auf. Ein Vorfall je Programm und Art."""
    finding = _bypass_finding(device, b)
    if not _is_news(store, finding, b):
        return
    result.new_items.append(f"{_('DNS an AdGuard vorbei')}: {b.program} ({b.kind})")
    _ingest(store, service, finding, now, result)


def _ingest(
    store: Any, service: IncidentService, finding: Finding, now: datetime, result: ReportResult
) -> None:
    before = store.incident_by_fingerprint(finding.fingerprint)
    incident = service.ingest(finding, at=now)
    if incident is None:
        return  # Einstufung lässt den Vorfall nicht zu
    if before is None or before.status is IncidentStatus.RESOLVED:
        result.incidents += 1
        store.add_event(
            Event(
                id=None,
                at=now,
                kind=EventKind.INCIDENT,
                title=incident.title,
                device_mac=incident.device_mac,
                detail="Laptop-Agent",
                severity=incident.severity,
            )
        )


def _auto_resolve(store: Any, service: IncidentService, finding: Finding, now: datetime) -> None:
    """Sicherheitsgrundlage wieder an → offenen Vorfall automatisch erledigen."""
    incident = store.incident_by_fingerprint(finding.fingerprint)
    if incident is not None and incident.is_open and incident.id is not None:
        service.transition(
            incident.id,
            IncidentStatus.RESOLVED,
            note="Laut Agent wieder eingeschaltet",
            at=now,
            manual=False,
        )
