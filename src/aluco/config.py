"""Einstellungen aus Umgebungsvariablen (Docker Compose liest sie aus ``.env``)."""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

from aluco.model import Severity

DEFAULT_DB_PATH = Path("data/aluco/aluco.db")
DEFAULT_INTERVAL_SECONDS = 300
DEFAULT_RETENTION_DAYS = 30
DEFAULT_AGENT_LEARN_HOURS = 24
DEFAULT_AGENT_UPLOAD_MB = 500


class ConfigError(ValueError):
    pass


Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_networks(raw: str | None, name: str = "ALUCO_EXCLUDE_NETS") -> tuple[Network, ...]:
    """Netze in CIDR-Schreibweise, durch Komma getrennt (``name`` für die Fehlermeldung)."""
    nets: list[Network] = []
    for item in (raw or "").split(","):
        if not item.strip():
            continue
        try:
            nets.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError as exc:
            raise ConfigError(f"{name}: {item.strip()!r} ist kein Netz") from exc
    return tuple(nets)


def plain_ip(ip: str | None) -> str | None:
    """Einheitliche Schreibweise; ``::ffff:a.b.c.d`` ist die IPv4-Adresse darin."""
    try:
        address = ipaddress.ip_address(ip or "")
    except ValueError:
        return None
    return str(getattr(address, "ipv4_mapped", None) or address)


def in_networks(ip: str | None, nets: tuple[Network, ...]) -> bool:
    plain = plain_ip(ip) if nets else None
    if ip is None or plain is None:
        return False
    address = ipaddress.ip_address(plain)
    if any(form in net for form in (ipaddress.ip_address(ip), address) for net in nets):
        return True
    if address.version == 6:
        return False
    # Auch das Netz kann so geschrieben sein: ::ffff:198.51.100.0/120. Ein größeres IPv6-Netz
    # wie ::/0 meint keine IPv4-Adressen.
    mapped = ipaddress.ip_address(f"::ffff:{address}")
    return any(net.version == 6 and net.prefixlen >= 96 and mapped in net for net in nets)


@dataclass(frozen=True, slots=True)
class AiSettings:
    enabled: bool = False
    provider: str = "claude"  # claude | ollama | openrouter
    model: str = "claude-opus-5-5"
    max_per_run: int = 5
    ollama_url: str = ""


def ai_settings_from_env(env: Mapping[str, str] | None = None) -> AiSettings:
    """KI-Vorbewertung: Claude direkt, Claude & Co. über OpenRouter oder lokal über Ollama."""
    e = os.environ if env is None else env
    enabled = e.get("ALUCO_AI_ENABLED", "").strip().lower() in {"1", "true", "yes"}
    provider = e.get("ALUCO_AI_PROVIDER", "").strip().lower() or "claude"
    if provider not in {"claude", "ollama", "openrouter"}:
        raise ConfigError("ALUCO_AI_PROVIDER muss claude, ollama oder openrouter sein")
    model = e.get("ALUCO_AI_MODEL", "").strip()
    ollama_url = e.get("ALUCO_AI_OLLAMA_URL", "").strip()
    if enabled and provider == "claude" and not e.get("ANTHROPIC_API_KEY", "").strip():
        raise ConfigError("ALUCO_AI_ENABLED=true, aber ANTHROPIC_API_KEY fehlt")
    if enabled and provider == "ollama":
        if not ollama_url.startswith(("http://", "https://")):
            raise ConfigError("ALUCO_AI_OLLAMA_URL fehlt (z. B. http://192.0.2.5:11434)")
        if not model or model.startswith("claude"):
            raise ConfigError("ALUCO_AI_MODEL: lokales Modell angeben (z. B. qwen3:4b)")
    if provider == "openrouter":
        model = model or "anthropic/claude-opus-5.5"
        if enabled and not e.get("OPENROUTER_API_KEY", "").strip():
            raise ConfigError("ALUCO_AI_ENABLED=true, aber OPENROUTER_API_KEY fehlt")
        if "/" not in model:
            raise ConfigError(
                "ALUCO_AI_MODEL: für OpenRouter mit Anbieter angeben, "
                "z. B. anthropic/claude-opus-5.5"
            )
    raw_max = e.get("ALUCO_AI_MAX_PER_RUN", "").strip() or "5"
    if not raw_max.isdigit():
        raise ConfigError("ALUCO_AI_MAX_PER_RUN muss eine Zahl sein")
    return AiSettings(
        enabled=enabled,
        provider=provider,
        model=model or "claude-opus-5-5",
        max_per_run=int(raw_max),
        ollama_url=ollama_url,
    )


@dataclass(frozen=True, slots=True)
class FirewallSettings:
    url: str | None = None
    key: str | None = field(default=None, repr=False)
    secret: str | None = field(default=None, repr=False)
    cert_sha256: str | None = None
    ca_file: str | None = None
    alias: str = "aluco_quarantine"
    arp: bool = True
    # Sperren und Freigeben in der Firewall nur mit ALUCO_FIREWALL_WRITE=true; sonst nur lesen.
    write: bool = False
    # Dort liegt die Sperrdatei, mit der Runner und Dashboard nacheinander schreiben.
    data_dir: Path | None = None

    def with_data_dir(self, path: Path) -> FirewallSettings:
        return replace(self, data_dir=path)

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    @property
    def can_write(self) -> bool:
        """Darf Aluco Adressen in den Alias eintragen oder daraus entfernen?"""
        return self.enabled and self.write


# Stehen statt eines Programmnamens, wenn osquery keinen Prozess zuordnen kann (#88).
NO_PROCESS = "(ohne Prozess)"  # Socket gehört keinem Prozess, z. B. dem macOS-Kern
PROCESS_GONE = "(Prozess beendet)"  # Prozess war bei der Abfrage schon weg
NO_NAME = "unbekannt"  # Agent vor Version 4 meldet keine Prozess-ID
PROGRAM_PLACEHOLDERS = frozenset({NO_PROCESS, PROCESS_GONE, NO_NAME})


def _allow_entry(item: str) -> str:
    """Groß/klein egal; zufällige Ports auch als ``dynamic/tcp …`` (englische Oberfläche)."""
    entry = " ".join(item.split()).casefold()
    if entry in {p.casefold() for p in PROGRAM_PLACEHOLDERS}:
        # Gäbe jeden Port ohne Programmnamen frei, auch feste – nur mit Port erlaubt.
        raise ConfigError(
            f"ALUCO_AGENT_PORT_ALLOW: {item.strip()!r} allein gibt jeden Port ohne "
            f"Programmnamen frei – mit Port angeben, z. B. 'dynamisch/udp {item.strip()}'"
        )
    return "dynamisch/" + entry[len("dynamic/") :] if entry.startswith("dynamic/") else entry


@dataclass(frozen=True, slots=True)
class AgentSettings:
    """Laptop-Agent: weniger Fehlalarme bei offenen Ports (#57), Datenverkehr (#75)."""

    # so lange nach dem ersten Bericht werden neue Ports nur gelernt
    learn_hours: int = DEFAULT_AGENT_LEARN_HOURS
    # Programme ("firefox") oder Einträge ("5000/tcp ControlCenter"), die nie gemeldet werden
    port_allow: frozenset[str] = frozenset()
    # #75: ausgehende Verbindungen und Datenmenge pro Programm speichern (standardmäßig aus)
    traffic: bool = False
    # so viele MB Upload eines Programms in einer Stunde werden ein Vorfall
    upload_mb: int = DEFAULT_AGENT_UPLOAD_MB
    # Programme, deren Upload nie gemeldet wird
    upload_allow: frozenset[str] = frozenset()
    # #82: weitere DNS-über-HTTPS-Server (Netze), zusätzlich zur eingebauten Liste
    doh_extra: tuple[Network, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "port_allow", frozenset(map(_allow_entry, self.port_allow)))
        object.__setattr__(
            self,
            "upload_allow",
            frozenset(" ".join(i.split()).casefold() for i in self.upload_allow),
        )


def agent_settings_from_env(env: Mapping[str, str] | None = None) -> AgentSettings:
    e = os.environ if env is None else env
    raw = (e.get("ALUCO_AGENT_LEARN_HOURS", "") or "").strip()
    try:
        hours = int(raw) if raw else DEFAULT_AGENT_LEARN_HOURS
    except ValueError as exc:
        raise ConfigError("ALUCO_AGENT_LEARN_HOURS muss eine Zahl sein") from exc
    if not 0 <= hours <= 24 * 30:
        raise ConfigError("ALUCO_AGENT_LEARN_HOURS muss zwischen 0 und 720 liegen")
    allow = frozenset(
        item for item in (e.get("ALUCO_AGENT_PORT_ALLOW", "") or "").split(",") if item.strip()
    )
    raw = (e.get("ALUCO_AGENT_UPLOAD_MB", "") or "").strip()
    try:
        upload_mb = int(raw) if raw else DEFAULT_AGENT_UPLOAD_MB
    except ValueError as exc:
        raise ConfigError("ALUCO_AGENT_UPLOAD_MB muss eine Zahl sein") from exc
    if not 1 <= upload_mb <= 1_000_000:
        raise ConfigError("ALUCO_AGENT_UPLOAD_MB muss zwischen 1 und 1000000 liegen")
    upload_allow = frozenset(
        item for item in (e.get("ALUCO_AGENT_UPLOAD_ALLOW", "") or "").split(",") if item.strip()
    )
    traffic = (e.get("ALUCO_AGENT_TRAFFIC", "") or "").strip().lower() in {"1", "true", "yes"}
    return AgentSettings(
        learn_hours=hours,
        port_allow=allow,
        traffic=traffic,
        upload_mb=upload_mb,
        upload_allow=upload_allow,
        doh_extra=parse_networks(e.get("ALUCO_AGENT_DOH_EXTRA", ""), "ALUCO_AGENT_DOH_EXTRA"),
    )


def firewall_settings_from_env(env: Mapping[str, str] | None = None) -> FirewallSettings:
    """OPNsense: nur aktiv mit OPNSENSE_URL, Schlüssel und TLS-Prüfung (Fingerprint oder CA)."""
    e = os.environ if env is None else env
    get = lambda k: (e.get(k, "") or "").strip() or None  # noqa: E731
    fw = FirewallSettings(
        url=get("OPNSENSE_URL"),
        key=get("OPNSENSE_API_KEY"),
        secret=get("OPNSENSE_API_SECRET"),
        cert_sha256=get("OPNSENSE_CERT_SHA256"),
        ca_file=get("OPNSENSE_CA_FILE"),
        alias=get("OPNSENSE_ALIAS") or "aluco_quarantine",
        arp=(get("OPNSENSE_ARP") or "true").lower() in {"1", "true", "yes"},
        write=_firewall_write(get("ALUCO_FIREWALL_WRITE")),
    )
    if fw.enabled:
        if not fw.url or not fw.url.startswith("https://"):
            raise ConfigError("OPNSENSE_URL muss mit https:// beginnen")
        if not (fw.key and fw.secret):
            raise ConfigError("OPNSENSE_URL gesetzt, aber OPNSENSE_API_KEY/SECRET fehlen")
        if not (fw.cert_sha256 or fw.ca_file):
            raise ConfigError("OPNsense: OPNSENSE_CERT_SHA256 oder OPNSENSE_CA_FILE angeben")
    return fw


def _firewall_write(raw: str | None) -> bool:
    """Ein Tippfehler stoppt den Start – er soll nicht still wie „aus" oder „an" wirken."""
    value = (raw or "false").lower()
    if value in {"1", "true", "yes"}:
        return True
    if value in {"0", "false", "no"}:
        return False
    raise ConfigError(
        f"ALUCO_FIREWALL_WRITE muss true oder false sein (auch 1/0, yes/no), nicht {raw!r}"
    )


def db_path_from_env(env: Mapping[str, str] | None = None) -> Path:
    """Nur der Datenbankpfad – für Befehle, die keine Datenquellen brauchen."""
    e = os.environ if env is None else env
    return Path(e.get("ALUCO_DB_PATH", "").strip() or DEFAULT_DB_PATH)


def _weekday(raw: str | None) -> int:
    from aluco.report import parse_weekday

    try:
        return 6 if raw is None else parse_weekday(raw)
    except ValueError as exc:
        raise ConfigError(f"ALUCO_REPORT_WEEKDAY: {exc}") from exc


def _language(raw: str | None) -> str:
    from aluco.i18n import LanguageError, parse_language

    try:
        return parse_language(raw)
    except LanguageError as exc:
        raise ConfigError(f"ALUCO_LANGUAGE: {exc}") from exc


def _timezone(raw: str | None) -> str:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    name = raw or "UTC"
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(f"TZ: unbekannte Zeitzone {name!r}") from exc
    return name


@dataclass(frozen=True, slots=True)
class Config:
    db_path: Path = DEFAULT_DB_PATH
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS
    retention_days: int = DEFAULT_RETENTION_DAYS

    adguard_url: str | None = None
    adguard_user: str | None = None
    adguard_password: str | None = field(default=None, repr=False)

    netalertx_url: str | None = None
    netalertx_token: str | None = field(default=None, repr=False)

    ntfy_url: str | None = None  # komplette Topic-URL, z. B. https://ntfy.example/aluco-xyz
    ntfy_token: str | None = field(default=None, repr=False)
    notify_min_severity: Severity = Severity.MEDIUM
    notify_minimal: bool = False  # nur "neuer Vorfall" ohne Gerät/Domain im Text
    ai: AiSettings = field(default_factory=AiSettings)
    firewall: FirewallSettings = field(default_factory=FirewallSettings)
    threat_feeds: str | None = None  # None = Standardliste; "off" = aus
    nrd_feeds: str | None = None  # neu registrierte Domains; None = HaGeZi 14 Tage; "off" = aus
    nrd_allow: str | None = None  # eigene Domains, die nie als "neu registriert" gelten
    report_enabled: bool = True  # Wochenbericht über ntfy (nur mit NTFY_URL)
    report_weekday: int = 6  # Montag = 0 … Sonntag = 6
    report_hour: int = 18
    source_alert_minutes: int = 30  # Quelle nicht erreichbar → Push nach so vielen Minuten
    timezone: str = "UTC"
    language: str = "de"  # ALUCO_LANGUAGE: de | en (Wochenbericht, später auch Meldungen)
    # Netze, aus denen Aluco nichts übernimmt – weder Geräte noch DNS-Anfragen (z. B. ein
    # Firmen-VLAN). Greift vor jeder Einstufung, auch nach einer abgebrochenen Einrichtung.
    exclude_nets: tuple[Network, ...] = ()
    # #82: so viele volle Stunden ohne DNS-Anfrage über AdGuard → Vorfall; 0 = aus
    dns_silent_hours: int = 12
    # Agent eines benutzten Laptops berichtet so viele Stunden nicht → Vorfall; 0 = aus.
    # Standardmäßig aus, bis das Verhalten schlafender Laptops gemessen ist (Empfehlung: 24).
    agent_silent_hours: int = 0

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Config:
        e = os.environ if env is None else env

        def opt(name: str) -> str | None:
            value = e.get(name, "").strip()
            return value or None

        def integer(name: str, default: int, minimum: int) -> int:
            raw = opt(name)
            if raw is None:
                return default
            try:
                value = int(raw)
            except ValueError as exc:
                raise ConfigError(f"{name} muss eine Zahl sein, nicht {raw!r}") from exc
            if value < minimum:
                raise ConfigError(f"{name} muss mindestens {minimum} sein")
            return value

        severity_raw = (opt("ALUCO_NOTIFY_MIN_SEVERITY") or "medium").upper()
        try:
            severity = Severity[severity_raw]
        except KeyError as exc:
            names = ", ".join(s.name.lower() for s in Severity)
            raise ConfigError(f"ALUCO_NOTIFY_MIN_SEVERITY: eines von {names}") from exc

        cfg = cls(
            db_path=Path(opt("ALUCO_DB_PATH") or DEFAULT_DB_PATH),
            interval_seconds=integer("ALUCO_INTERVAL_SECONDS", DEFAULT_INTERVAL_SECONDS, 30),
            retention_days=integer("ALUCO_RETENTION_DAYS", DEFAULT_RETENTION_DAYS, 1),
            adguard_url=opt("ADGUARD_URL"),
            adguard_user=opt("ADGUARD_USER"),
            adguard_password=opt("ADGUARD_PASSWORD"),
            netalertx_url=opt("NETALERTX_URL"),
            netalertx_token=opt("NETALERTX_API_TOKEN"),
            ntfy_url=opt("NTFY_URL"),
            ntfy_token=opt("NTFY_TOKEN"),
            notify_min_severity=severity,
            notify_minimal=(opt("ALUCO_NOTIFY_MINIMAL") or "false").lower() in {"1", "true", "yes"},
            ai=ai_settings_from_env(e),
            firewall=firewall_settings_from_env(e),
            threat_feeds=opt("ALUCO_THREAT_FEEDS"),
            nrd_feeds=opt("ALUCO_NRD_FEEDS"),
            nrd_allow=opt("ALUCO_NRD_ALLOW"),
            report_enabled=(opt("ALUCO_REPORT") or "on").lower() not in {"off", "false", "0", "no"},
            report_weekday=_weekday(opt("ALUCO_REPORT_WEEKDAY")),
            report_hour=integer("ALUCO_REPORT_HOUR", 18, 0),
            source_alert_minutes=integer("ALUCO_SOURCE_ALERT_MINUTES", 30, 5),
            timezone=_timezone(opt("TZ")),
            language=_language(opt("ALUCO_LANGUAGE")),
            exclude_nets=parse_networks(opt("ALUCO_EXCLUDE_NETS")),
            dns_silent_hours=integer("ALUCO_DNS_SILENT_HOURS", 12, 0),
            agent_silent_hours=integer("ALUCO_AGENT_SILENT_HOURS", 0, 0),
        )
        if cfg.agent_silent_hours > 720:
            raise ConfigError("ALUCO_AGENT_SILENT_HOURS muss 0 (aus) oder 1 bis 720 sein")
        if cfg.dns_silent_hours and not 2 <= cfg.dns_silent_hours <= 168:
            raise ConfigError("ALUCO_DNS_SILENT_HOURS muss 0 (aus) oder 2 bis 168 sein")
        if cfg.report_hour > 23:
            raise ConfigError("ALUCO_REPORT_HOUR muss zwischen 0 und 23 liegen")
        try:
            from aluco.threatintel import ThreatIntelError, parse_feeds

            parse_feeds(cfg.threat_feeds)
        except ThreatIntelError as exc:
            raise ConfigError(f"ALUCO_THREAT_FEEDS: {exc}") from exc
        try:
            from aluco.nrd import parse_allow, parse_nrd_feeds

            parse_nrd_feeds(cfg.nrd_feeds)
            parse_allow(cfg.nrd_allow)
        except ThreatIntelError as exc:
            raise ConfigError(f"ALUCO_NRD_FEEDS/ALUCO_NRD_ALLOW: {exc}") from exc
        if cfg.adguard_url and not (cfg.adguard_user and cfg.adguard_password):
            raise ConfigError("ADGUARD_URL gesetzt, aber ADGUARD_USER/ADGUARD_PASSWORD fehlen")
        if cfg.netalertx_url and not cfg.netalertx_token:
            raise ConfigError("NETALERTX_URL gesetzt, aber NETALERTX_API_TOKEN fehlt")
        if not (cfg.adguard_url or cfg.netalertx_url or cfg.firewall.enabled):
            raise ConfigError("Keine Datenquelle: ADGUARD_URL und/oder NETALERTX_URL setzen")
        return cfg
