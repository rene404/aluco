"""Dashboard: Übersicht, Vorfälle, Geräte.

Sicherheit: Login mit Passwort, Sitzungs-Cookie (HttpOnly, SameSite=Strict),
Herkunftsprüfung bei POST (CSRF), strikte Content-Security-Policy, keine externen
Ressourcen. Gedacht nur fürs Heimnetz bzw. VPN – nie direkt ins Internet.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import escape
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from aluco import __version__, i18n
from aluco.adapters.base import AdapterError
from aluco.agent import POSTURE_CHECKS, AgentError, hash_token, process_report
from aluco.ai import AssessmentError, Assessor, assess_incident
from aluco.config import (
    AgentSettings,
    AiSettings,
    ConfigError,
    FirewallSettings,
    Network,
    agent_settings_from_env,
    ai_settings_from_env,
    db_path_from_env,
    firewall_settings_from_env,
    in_networks,
    parse_networks,
)
from aluco.devices import (
    DeviceBlockedError,
    DeviceNotFoundError,
    delete_legacy_data,
    update_device,
)
from aluco.incidents import ALLOWED_TRANSITIONS, IncidentService, TransitionError
from aluco.model import (
    OPEN_STATUSES,
    IncidentStatus,
    Severity,
    TrustLevel,
    normalize_mac,
    utcnow,
)
from aluco.policy import Action, allows
from aluco.quarantine import Blocker, QuarantineError, disconnect, release
from aluco.store import Store
from aluco.web import views
from aluco.web.auth import LoginThrottle, Sessions, check_password
from aluco.web.theme import Theme, ThemeError

HERE = Path(__file__).parent
COOKIE = "aluco_session"
PUBLIC_PATHS = ("/login", "/static/", "/healthz", "/theme.css")
AGENT_PATH = "/api/agent/"  # eigene Anmeldung per Token, kein Cookie → keine CSRF-Gefahr
MAX_REPORT_BYTES = 2 * 1024 * 1024  # mit Verbindungen und Datenmenge (#75)
MIN_REPORT_INTERVAL = 30  # Sekunden zwischen zwei Berichten eines Agenten

SEVERITY_DE = {
    Severity.INFO: "Info",
    Severity.LOW: "niedrig",
    Severity.MEDIUM: "mittel",
    Severity.HIGH: "hoch",
    Severity.CRITICAL: "kritisch",
}
STATUS_DE = {
    IncidentStatus.NEW: "neu",
    IncidentStatus.INVESTIGATING: "in Prüfung",
    IncidentStatus.IGNORED: "ignoriert",
    IncidentStatus.DISCONNECTED: "getrennt",
    IncidentStatus.RESOLVED: "erledigt",
}
ACTION_DE = {
    IncidentStatus.INVESTIGATING: "Prüfen",
    IncidentStatus.IGNORED: "Ignorieren",
    IncidentStatus.RESOLVED: "Erledigt",
    IncidentStatus.NEW: "Wieder öffnen",
}
TRUST_DE = {
    TrustLevel.KNOWN: "bekannt",
    TrustLevel.IOT: "IoT",
    TrustLevel.GUEST: "Gast",
    TrustLevel.UNKNOWN: "unbekannt",
    TrustLevel.COMPANY: "Firma",
}
STATUS_FILTERS: dict[str, frozenset[IncidentStatus] | None] = {
    "open": OPEN_STATUSES,
    "ignored": frozenset({IncidentStatus.IGNORED}),
    "resolved": frozenset({IncidentStatus.RESOLVED, IncidentStatus.DISCONNECTED}),
    "all": None,
}


@dataclass(frozen=True, slots=True)
class WebConfig:
    db_path: Path
    password: str = field(repr=False)
    host: str = "0.0.0.0"  # noqa: S104 – im Heimnetz erreichbar; Zugriff nur mit Login
    port: int = 8088
    secure_cookies: bool = False  # True, sobald das Dashboard per HTTPS erreichbar ist
    session_hours: int = 12
    timezone: str = "UTC"
    ai: AiSettings = field(default_factory=AiSettings)
    firewall: FirewallSettings = field(default_factory=FirewallSettings)
    # Zusätzlich erlaubte Hostnamen (IP-Adressen und localhost sind immer erlaubt).
    allowed_hosts: tuple[str, ...] = ()
    # Hinter Caddy: X-Forwarded-For/-Proto von 127.0.0.1 übernehmen (echte Client-IP).
    trust_proxy: bool = False
    language: str = "de"  # ALUCO_LANGUAGE: de | en
    agent: AgentSettings = field(default_factory=AgentSettings)
    theme: Theme = field(default_factory=Theme)  # ALUCO_UI_ACCENT
    # ALUCO_EXCLUDE_NETS: Geräte mit einer Adresse darin trennt das Dashboard nicht.
    exclude_nets: tuple[Network, ...] = ()

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> WebConfig:
        e = dict(os.environ) if env is None else env
        password = e.get("ALUCO_DASHBOARD_PASSWORD", "")
        if len(password) < 12:
            raise ConfigError("ALUCO_DASHBOARD_PASSWORD fehlt oder ist kürzer als 12 Zeichen")
        try:
            port = int(e.get("ALUCO_WEB_PORT", "") or 8088)
        except ValueError as exc:
            raise ConfigError("ALUCO_WEB_PORT muss eine Zahl sein") from exc
        tz = e.get("TZ", "") or "UTC"
        try:
            ZoneInfo(tz)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ConfigError(f"Unbekannte Zeitzone TZ={tz!r}") from exc
        return cls(
            db_path=db_path_from_env(e),
            password=password,
            host=e.get("ALUCO_WEB_HOST", "") or "0.0.0.0",  # noqa: S104
            port=port,
            secure_cookies=e.get("ALUCO_WEB_SECURE_COOKIES", "").lower() in {"1", "true", "yes"},
            timezone=tz,
            ai=ai_settings_from_env(e),
            firewall=firewall_settings_from_env(e),
            agent=agent_settings_from_env(e),
            theme=_theme(e.get("ALUCO_UI_ACCENT")),
            exclude_nets=parse_networks(e.get("ALUCO_EXCLUDE_NETS")),
            trust_proxy=e.get("ALUCO_WEB_TRUST_PROXY", "").lower() in {"1", "true", "yes"},
            language=_language(e.get("ALUCO_LANGUAGE")),
            allowed_hosts=tuple(
                h.strip().lower()
                for h in e.get("ALUCO_WEB_ALLOWED_HOSTS", "").replace(",", " ").split()
                if h.strip()
            ),
        )


def _theme(raw: str | None) -> Theme:
    try:
        return Theme.parse(raw)
    except ThemeError as exc:
        raise ConfigError(str(exc)) from exc


def _language(raw: str | None) -> str:
    try:
        return i18n.parse_language(raw)
    except i18n.LanguageError as exc:
        raise ConfigError(f"ALUCO_LANGUAGE: {exc}") from exc


def _with_notes(error: Exception, text: str | None = None) -> str:
    """Fehlertext samt Hinweisen, z. B. dass eine Adresse vielleicht noch gesperrt ist."""
    return " ".join([text or str(error), *getattr(error, "__notes__", ())])


def _database_busy(error: sqlite3.OperationalError) -> Response:
    """Der Runner schreibt gerade und gab die Datenbank nicht rechtzeitig frei. Jeder andere
    Datenbankfehler bleibt ein Fehler."""
    if getattr(error, "sqlite_errorcode", 0) & 0xFF != sqlite3.SQLITE_BUSY:
        raise error
    text = i18n._("Die Datenbank ist gerade belegt – bitte in einigen Minuten erneut versuchen.")
    return PlainTextResponse(_with_notes(error, text), status_code=503)


def create_app(
    cfg: WebConfig, assessor: Assessor | None = None, blocker: Blocker | None = None
) -> Starlette:
    """``assessor``/``blocker``: für Tests; sonst aus der Konfiguration erzeugt."""
    i18n.set_language(cfg.language)
    if blocker is None and cfg.firewall.can_write:  # ohne ALUCO_FIREWALL_WRITE nur lesen
        from aluco.runner import build_firewall

        blocker = build_firewall(cfg.firewall.with_data_dir(cfg.db_path.parent))
    if assessor is None and cfg.ai.enabled:
        from aluco.ai import build_assessor

        assessor = build_assessor(cfg.ai)
    # OPNsense eingerichtet, Schreiben aber aus: eigener Hinweis statt „Braucht die Firewall“.
    firewall_read_only = blocker is None and cfg.firewall.enabled
    sessions = Sessions(cfg.session_hours * 3600)
    throttle = LoginThrottle()
    tz = ZoneInfo(cfg.timezone)

    templates = Environment(
        loader=FileSystemLoader(HERE / "templates"),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    templates.globals.update(
        version=__version__,
        SEVERITY_DE=SEVERITY_DE,
        STATUS_DE=STATUS_DE,
        ACTION_DE=ACTION_DE,
        TRUST_DE=TRUST_DE,
        TrustLevel=TrustLevel,
        transitions=lambda s: [t for t in ACTION_DE if t in ALLOWED_TRANSITIONS[s]],
        rel=lambda dt: views.relative(dt, utcnow(), tz),
        fmt_int=i18n.fmt_int,
        fmt_dec=i18n.fmt_dec,
        fmt_bytes=views.fmt_bytes,
        _=i18n._,
        ngettext=i18n.ngettext,
        lang=i18n.get_language(),
        abbr=views.abbreviation,
        tone=views.event_tone,
        explain=views.explain,
        ai_enabled=assessor is not None,
        firewall_enabled=blocker is not None,
        firewall_read_only=firewall_read_only,
        may_disconnect=lambda d: allows(d, Action.DISCONNECT),
        excluded=lambda d: in_networks(d.ip, cfg.exclude_nets),
        has_dns_data=lambda d: allows(d, Action.DNS_CAPTURE),
    )
    templates.filters["local"] = lambda dt: dt.astimezone(tz).strftime(i18n._("%d.%m.%Y %H:%M"))
    templates.filters["localdate"] = lambda dt: dt.astimezone(tz).strftime(i18n._("%d.%m.%Y"))

    def render(request: Request, name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        if "nav_open" not in ctx and request.url.path != "/login":
            with store() as s:
                ctx["nav_open"] = len(s.incidents(OPEN_STATUSES))
        html = templates.get_template(name).render(request=request, path=request.url.path, **ctx)
        return HTMLResponse(html, status_code=status_code)

    @contextmanager
    def store() -> Iterator[Store]:
        s = Store(cfg.db_path)
        try:
            yield s
        finally:
            s.close()

    def is_htmx(request: Request) -> bool:
        return request.headers.get("HX-Request") == "true"

    # --- Anmeldung ----------------------------------------------------------------

    async def login_page(request: Request) -> Response:
        return render(request, "login.html")

    async def login(request: Request) -> Response:
        client = request.client.host if request.client else "?"
        if throttle.blocked(client):
            return render(
                request, "login.html", 429, error=i18n._("Zu viele Versuche. Bitte später erneut.")
            )
        form = await request.form()
        if not check_password(str(form.get("password", "")), cfg.password):
            throttle.fail(client)
            return render(request, "login.html", 401, error=i18n._("Passwort falsch."))
        throttle.reset(client)
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(
            COOKIE,
            sessions.create(),
            max_age=cfg.session_hours * 3600,
            httponly=True,
            samesite="strict",
            secure=cfg.secure_cookies,
        )
        return response

    async def logout(request: Request) -> Response:
        sessions.drop(request.cookies.get(COOKIE))
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(COOKIE)
        return response

    async def healthz(_: Request) -> Response:
        return PlainTextResponse("ok")

    theme_css = cfg.theme.css()

    async def theme(_: Request) -> Response:
        return Response(theme_css, media_type="text/css", headers={"Cache-Control": "no-cache"})

    # --- Seiten -------------------------------------------------------------------

    async def overview(request: Request) -> Response:
        rng = "7d" if request.query_params.get("range") == "7d" else "24h"
        flt = request.query_params.get("events", "all")
        if flt not in views.EVENT_GROUPS:
            flt = "all"
        kinds = views.EVENT_GROUPS.get(flt)
        now = utcnow()
        day_ago = now - timedelta(hours=24)
        with store() as s:
            devices = {d.mac: d for d in s.devices()}
            open_incidents = s.incidents(OPEN_STATUSES)
            last_run_raw = s.cursor("runner:last_run")
            last_errors = [e for e in (s.cursor("runner:last_errors") or "").split("\n") if e]
            last_incomplete = [
                n for n in (s.cursor("runner:last_incomplete") or "").split("\n") if n
            ]
            week = s.dns_hourly(since=now - timedelta(days=8))
            events = views.collapse_events(s.events(limit=500, kinds=kinds), limit=12)
            top = s.top_devices(since=day_ago)
            top_blocked = s.top_blocked_domains(since=day_ago)
            # "Seit deinem letzten Besuch": ein Besuch endet nach 30 Min. Pause.
            last_visit_raw, prev_raw = s.cursor("web:last_visit"), s.cursor("web:prev_visit")
            last_visit = datetime.fromisoformat(last_visit_raw) if last_visit_raw else None
            if last_visit is None or now - last_visit > timedelta(minutes=30):
                prev_raw = last_visit_raw
                if prev_raw:
                    s.set_cursor("web:prev_visit", prev_raw)
            s.set_cursor("web:last_visit", now.isoformat())
            prev_visit = datetime.fromisoformat(prev_raw) if prev_raw else None
            since_events = s.events(limit=500, since=prev_visit) if prev_visit else []
            from aluco.report import build_report

            week_report = build_report(s, end=now)

        chart = (
            views.hourly_chart(week, now, tz) if rng == "24h" else views.daily_chart(week, now, tz)
        )
        last24 = [(t, b) for h, t, b in week if h > day_ago - timedelta(hours=1)]
        prev24 = [t for h, t, _ in week if day_ago - timedelta(hours=25) < h <= day_ago]
        total24 = sum(t for t, _ in last24)
        blocked24 = sum(b for _, b in last24)
        change = round((total24 - sum(prev24)) / sum(prev24) * 100) if sum(prev24) else None
        by_severity = {sev: 0 for sev in sorted(Severity, reverse=True)}
        for i in open_incidents:
            by_severity[i.severity] += 1
        online = [d for d in devices.values() if d.online]
        offline = [d for d in devices.values() if d.online is False]
        peak_top = top[0][1] if top else 1
        return render(
            request,
            "overview.html",
            nav_open=len(open_incidents),
            situation=views.situation(open_incidents),
            since_text=views.since_summary(since_events),
            prev_visit=prev_visit,
            devices=devices,
            online=len(online),
            offline=len(offline),
            by_severity=by_severity,
            open_count=len(open_incidents),
            total24=total24,
            blocked24=blocked24,
            blocked_pct=round(blocked24 / total24 * 100, 1) if total24 else 0,
            change=change,
            last_run=datetime.fromisoformat(last_run_raw) if last_run_raw else None,
            last_errors=last_errors,
            last_incomplete=last_incomplete,
            chart=chart,
            rng=rng,
            events=events,
            event_filter=flt,
            top=[(devices.get(mac), n, round(n / peak_top * 100, 1)) for mac, n in top],
            top_blocked=top_blocked,
            week_report=week_report,
        )

    async def incidents(request: Request) -> Response:
        flt = request.query_params.get("status", "open")
        if flt not in STATUS_FILTERS:
            flt = "open"
        with store() as s:
            everything = s.incidents()
            devices = {d.mac: d for d in s.devices()}
            assessments = s.assessments()
        counts = {
            key: sum(1 for i in everything if statuses is None or i.status in statuses)
            for key, statuses in STATUS_FILTERS.items()
        }
        statuses = STATUS_FILTERS[flt]
        items = [i for i in everything if statuses is None or i.status in statuses]
        return render(
            request,
            "incidents.html",
            incidents=items,
            devices=devices,
            filter=flt,
            counts=counts,
            nav_open=counts["open"],
            assessments=assessments,
        )

    async def incident_status(request: Request) -> Response:
        incident_id = request.path_params["incident_id"]
        form = await request.form()
        try:
            new_status = IncidentStatus(str(form.get("status", "")))
        except ValueError:
            return PlainTextResponse(i18n._("Unbekannter Status"), status_code=400)
        note = str(form.get("note", ""))[:500]
        # Adresse aus der Rückfrage; ohne Angabe (kein Aufruf über den Knopf) kein Vergleich.
        confirmed_ip = str(form["ip"]) if "ip" in form else None
        if new_status is IncidentStatus.DISCONNECTED:
            # Nur mit Firewall und ausdrücklicher Bestätigung – nie ein Schein-Status.
            if blocker is None:
                reason = (
                    i18n._("Schreiben in die Firewall ist aus (ALUCO_FIREWALL_WRITE)")
                    if firewall_read_only
                    else i18n._("Braucht die Firewall (Stufe 1)")
                )
                return PlainTextResponse(reason, status_code=400)
            if form.get("confirm") != "ja":
                return PlainTextResponse(i18n._("Trennen muss bestätigt werden"), status_code=400)

        def work() -> Response | tuple[Any, Any, Any]:
            # Im Thread (#115): Trennen ruft die Firewall synchron auf. Store-Verbindung
            # wird hier geöffnet – SQLite-Verbindungen bleiben in ihrem Thread.
            with store() as s:
                try:
                    if new_status is IncidentStatus.DISCONNECTED:
                        updated = disconnect(
                            s,
                            blocker,  # type: ignore[arg-type]
                            incident_id,
                            note=note,
                            exclude_nets=cfg.exclude_nets,
                            confirmed_ip=confirmed_ip,
                        )
                    else:
                        with s.transaction():
                            updated = IncidentService(s).transition(
                                incident_id, new_status, note=note
                            )
                except KeyError as e:
                    text = _with_notes(e, i18n._("Vorfall nicht gefunden"))
                    return PlainTextResponse(text, status_code=404)
                except TransitionError as e:
                    return PlainTextResponse(_with_notes(e), status_code=409)
                except (AdapterError, QuarantineError) as e:
                    return PlainTextResponse(
                        i18n._("Trennen fehlgeschlagen: {error}", error=_with_notes(e)),
                        status_code=502,
                    )
                except sqlite3.OperationalError as e:
                    return _database_busy(e)
                return updated, {d.mac: d for d in s.devices()}, s.assessments()

        outcome = await run_in_threadpool(work)
        if isinstance(outcome, Response):
            return outcome
        updated, devices, assessments = outcome
        if is_htmx(request):
            return render(
                request,
                "_incident_card.html",
                i=updated,
                devices=devices,
                assessments=assessments,
                open=True,
            )
        return RedirectResponse("/incidents", status_code=303)

    async def incident_assess(request: Request) -> Response:
        """KI-Einschätzung von Hand anfordern (oder erneuern)."""
        if assessor is None:
            return PlainTextResponse(i18n._("KI-Vorbewertung ist nicht aktiviert"), status_code=400)
        incident_id = request.path_params["incident_id"]

        def work() -> Response | tuple[Any, Any, Any, str]:
            # Im Thread (#115): ein Modellaufruf dauert Sekunden und blockiert sonst alles.
            error = ""
            with store() as s:
                try:
                    result = assess_incident(s, assessor, incident_id)  # schreibt nur am Ende
                    if result is None:
                        error = i18n._("Dieses Gerät ist nicht für die KI-Bewertung freigegeben.")
                except KeyError:
                    return PlainTextResponse(i18n._("Vorfall nicht gefunden"), status_code=404)
                except AssessmentError as e:
                    error = str(e)
                return (
                    s.incident_by_id(incident_id),
                    {d.mac: d for d in s.devices()},
                    s.assessments(),
                    error,
                )

        outcome = await run_in_threadpool(work)
        if isinstance(outcome, Response):
            return outcome
        incident, devices, assessments, error = outcome
        if incident is None:  # während der Bewertung gelöscht oder ausgeblendet
            return PlainTextResponse(i18n._("Vorfall nicht gefunden"), status_code=404)
        if is_htmx(request):
            return render(
                request,
                "_incident_card.html",
                i=incident,
                devices=devices,
                assessments=assessments,
                ai_error=error,
                open=True,
            )
        return RedirectResponse("/incidents", status_code=303)

    async def rules_page(request: Request) -> Response:
        from aluco.ai import RULE_TEXT
        from aluco.quality import IGNORE_WARN_RATE, MIN_DECISIONS, rule_quality

        days = 90 if request.query_params.get("days") == "90" else 30
        since = utcnow() - timedelta(days=days)
        with store() as s:
            history = s.history(since=since)
            started = s.history_start()
        stats = rule_quality(history, since, rules=tuple(RULE_TEXT))
        return render(
            request,
            "rules.html",
            stats=stats,
            days=days,
            since_first=started,
            flagged=[q for q in stats if q.flagged],
            warn_pct=round(IGNORE_WARN_RATE * 100),
            min_decisions=MIN_DECISIONS,
            RULE_NAME_DE=views.RULE_NAME_DE,
            duration=views.duration,
        )

    async def devices_page(request: Request) -> Response:
        q = request.query_params.get("q", "").strip()[:100]
        trust_filter = request.query_params.get("trust", "all")
        now = utcnow()
        with store() as s:
            all_devices = s.devices()
            hourly = s.dns_hourly_by_device(since=now - timedelta(hours=24))
            open_incidents = s.incidents(OPEN_STATUSES)
            agents = s.agents()
            blocks = s.blocks()
        worst: dict[str, Severity] = {}
        open_count: dict[str, int] = {}
        for i in open_incidents:
            if i.device_mac:
                open_count[i.device_mac] = open_count.get(i.device_mac, 0) + 1
                worst[i.device_mac] = max(worst.get(i.device_mac, i.severity), i.severity)

        def matches(d: Any) -> bool:
            hay = " ".join(filter(None, [d.label, d.ip, d.mac, d.vendor, d.hostname])).lower()
            return (trust_filter == "all" or d.trust.value == trust_filter) and (
                not q or q.lower() in hay
            )

        shown = [d for d in all_devices if matches(d)]
        # Offene Vorfälle zuerst, dann online, dann Name
        shown.sort(key=lambda d: (-worst.get(d.mac, -1), not d.online, d.label.lower()))
        counts = {t.value: sum(1 for d in all_devices if d.trust is t) for t in TrustLevel}
        counts["all"] = len(all_devices)
        return render(
            request,
            "devices.html",
            devices=shown,
            total=len(all_devices),
            online=sum(1 for d in all_devices if d.online),
            offline=sum(1 for d in all_devices if d.online is False),
            spark={
                d.mac: views.sparkline(hourly.get(d.mac, {}), now)
                for d in shown
                if allows(d, Action.DNS_CAPTURE)
            },
            worst=worst,
            open_count=open_count,
            q=q,
            trust_filter=trust_filter,
            counts=counts,
            agents=agents,
            blocks=blocks,
        )

    async def device_detail(request: Request) -> Response:
        try:
            mac = normalize_mac(request.path_params["mac"])
        except ValueError:
            return PlainTextResponse(i18n._("Ungültige MAC-Adresse"), status_code=400)
        only_new = request.query_params.get("new") == "1"
        now = utcnow()
        week_ago = now - timedelta(days=7)
        with store() as s:
            device = s.device(mac)
            if device is None:
                return PlainTextResponse(i18n._("Gerät nicht gefunden"), status_code=404)
            dns = allows(device, Action.DNS_CAPTURE)
            rows = s.dns_hourly(since=week_ago, mac=mac) if dns else []
            domains = s.device_domain_stats(mac, since=week_ago) if dns else []
            items = [i for i in s.incidents() if i.device_mac == mac]
            history = views.collapse_events(s.events(limit=200, device_mac=mac), limit=10)
            # Agentendaten zeigen Verhalten: nur für Geräte, die einen Agenten haben dürfen.
            agent = s.agent(mac) if allows(device, Action.AGENT) else None
            host = s.host_items(mac) if agent else []
            traffic = s.top_traffic(mac, since=now - timedelta(hours=24)) if agent else []
            conns = s.connections(mac, since=now - timedelta(hours=24)) if agent else []
            block = s.block(mac)
            # Altdaten (vor 0.9.0) eines nicht eingestuften Geräts: ausgeblendet, löschbar.
            legacy = s.behaviour_data(mac) if device.trust is TrustLevel.UNKNOWN else None
        if only_new:
            domains = [d for d in domains if d[1] >= week_ago]
        return render(
            request,
            "device.html",
            d=device,
            chart=views.daily_chart(rows, now, tz),
            behaviour=views.active_hours(rows, tz),
            domains=domains,
            domain_count=len({x[0] for x in domains}),
            week_ago=week_ago,
            only_new=only_new,
            incidents=items,
            history=history,
            agent=agent,
            block=block,
            host_ports=[h for h in host if h["kind"] == "port"],
            host_autostart=[h for h in host if h["kind"] == "autostart"],
            host_logins=[h for h in host if h["kind"] == "login"],
            traffic_enabled=cfg.agent.traffic,
            traffic=traffic,
            connections=conns,
            day_ago=now - timedelta(hours=24),
            posture_names={k: v[0] for k, v in POSTURE_CHECKS.items()},
            legacy=legacy if legacy and any(legacy) else None,
            forgot=(
                request.query_params.get("forgot", "")
                if re.fullmatch(r"\d{1,6}-\d{1,6}", request.query_params.get("forgot", ""))
                else ""
            ),
            saved=request.query_params.get("saved") == "1",
            released=request.query_params.get("released") == "1",
            deleted=(
                request.query_params.get("deleted", "")
                if re.fullmatch(r"\d{1,6}-\d{1,6}", request.query_params.get("deleted", ""))
                else ""
            ),
        )

    async def device_release(request: Request) -> Response:
        """Getrenntes Gerät wieder freigeben."""
        if blocker is None:
            reason = (
                i18n._("Schreiben in die Firewall ist aus (ALUCO_FIREWALL_WRITE)")
                if firewall_read_only
                else i18n._("Keine Firewall eingerichtet")
            )
            return PlainTextResponse(reason, status_code=400)
        try:
            mac = normalize_mac(request.path_params["mac"])
        except ValueError:
            return PlainTextResponse(i18n._("Ungültige MAC-Adresse"), status_code=400)

        def work() -> Response | None:
            with store() as s:  # im Thread (#115): Firewall-Aufruf ist synchron
                try:
                    release(s, blocker, mac)  # type: ignore[arg-type]
                except (AdapterError, QuarantineError) as e:
                    return PlainTextResponse(
                        i18n._("Freigeben fehlgeschlagen: {error}", error=e), status_code=502
                    )
                except sqlite3.OperationalError as e:
                    return _database_busy(e)
            return None

        failed = await run_in_threadpool(work)
        if failed is not None:
            return failed
        target = f"/devices/{mac}?released=1"
        if is_htmx(request):
            return Response(status_code=204, headers={"HX-Redirect": target})
        return RedirectResponse(target, status_code=303)

    async def device_forget(request: Request) -> Response:
        """Altdaten eines nicht eingestuften Geräts löschen."""
        try:
            mac = normalize_mac(request.path_params["mac"])
            with store() as s:
                domains, incidents = delete_legacy_data(s, mac)
        except DeviceNotFoundError as e:
            return PlainTextResponse(str(e), status_code=404)
        except ValueError as e:
            return PlainTextResponse(str(e), status_code=400)
        target = f"/devices/{mac}?forgot={domains}-{incidents}"
        if is_htmx(request):  # Bestätigt über hx-confirm: Seite mit Ergebnis neu laden
            return Response(status_code=204, headers={"HX-Redirect": target})
        return RedirectResponse(target, status_code=303)

    async def device_update(request: Request) -> Response:
        form = await request.form()
        try:
            mac = normalize_mac(request.path_params["mac"])
            trust = TrustLevel(str(form.get("trust", "")))
            with store() as s:
                change = update_device(
                    s,
                    mac,
                    name=str(form.get("name", "")),
                    protected=form.get("protected") == "on",
                    notes=str(form.get("notes", "")),
                    trust=trust,
                )
        except DeviceBlockedError as e:
            return PlainTextResponse(str(e), status_code=409)
        except (ValueError, DeviceNotFoundError) as e:
            return PlainTextResponse(str(e), status_code=400)
        target = f"/devices/{mac}?saved=1"
        if trust is TrustLevel.COMPANY and change.previous is not TrustLevel.COMPANY:
            target += f"&deleted={change.domains_deleted}-{change.incidents_deleted}"
        return RedirectResponse(target, status_code=303)

    # --- Laptop-Agent ---------------------------------------------------------------

    last_report: dict[str, float] = {}

    async def agent_report(request: Request) -> Response:
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or len(auth) > 200:
            return JSONResponse({"error": "Token fehlt"}, status_code=401)
        try:
            length = int(request.headers.get("content-length", "0"))
        except ValueError:
            length = MAX_REPORT_BYTES + 1
        if length > MAX_REPORT_BYTES:
            return JSONResponse({"error": "Bericht zu groß"}, status_code=413)
        body = await request.body()
        if len(body) > MAX_REPORT_BYTES:
            return JSONResponse({"error": "Bericht zu groß"}, status_code=413)
        with store() as s:
            agent = s.agent_by_token_hash(hash_token(auth.removeprefix("Bearer ").strip()))
            if agent is None:
                return JSONResponse({"error": "Token ungültig"}, status_code=401)
            mac = str(agent["device_mac"])
            now_mono = time.monotonic()
            if now_mono - last_report.get(mac, -1e9) < MIN_REPORT_INTERVAL:
                return JSONResponse({"error": "Zu häufig"}, status_code=429)
            last_report[mac] = now_mono
            try:
                source = request.client.host if request.client else None
                result = process_report(s, mac, json.loads(body), settings=cfg.agent, source=source)
            except (AgentError, ValueError) as e:
                return JSONResponse({"error": str(e)}, status_code=400)
        return JSONResponse(
            {
                "ok": True,
                "lernlauf": result.learn_only,
                "neu": result.new_items,
                "vorfaelle": result.incidents,
            }
        )

    # --- Middleware ---------------------------------------------------------------

    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if not _host_allowed(request.headers.get("host", ""), cfg.allowed_hosts):
            # Schutz gegen DNS-Rebinding: fremde Hostnamen gar nicht erst bedienen.
            return PlainTextResponse("Unbekannter Hostname", status_code=400)
        path = request.url.path
        if path.startswith(AGENT_PATH):
            response = await call_next(request)  # Token-Prüfung im Handler
            response.headers["Cache-Control"] = "no-store"
            return response
        if not path.startswith(PUBLIC_PATHS) and not sessions.valid(request.cookies.get(COOKIE)):
            if is_htmx(request):
                return Response(status_code=401, headers={"HX-Redirect": "/login"})
            return RedirectResponse("/login", status_code=303)
        if request.method == "POST" and not _same_origin(request):
            return PlainTextResponse(i18n._("Herkunft der Anfrage ungültig"), status_code=403)
        response = await call_next(request)
        if is_htmx(request) and response.status_code >= 400:
            response = await _as_html(response)
        response.headers.update(
            {
                "Content-Security-Policy": (
                    "default-src 'self'; script-src 'self'; style-src 'self'; "
                    "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; "
                    "base-uri 'none'; object-src 'none'"
                ),
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "same-origin",
                "Cache-Control": "no-store",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            }
        )
        return response

    routes = [
        Route("/login", login_page, methods=["GET"]),
        Route("/login", login, methods=["POST"]),
        Route("/logout", logout, methods=["POST"]),
        Route("/healthz", healthz),
        Route("/theme.css", theme),
        Route("/api/agent/report", agent_report, methods=["POST"]),
        Route("/", overview),
        Route("/incidents", incidents),
        Route("/incidents/{incident_id:int}/status", incident_status, methods=["POST"]),
        Route("/incidents/{incident_id:int}/assess", incident_assess, methods=["POST"]),
        Route("/rules", rules_page),
        Route("/devices", devices_page),
        Route("/devices/{mac}", device_detail),
        Route("/devices/{mac}", device_update, methods=["POST"]),
        Route("/devices/{mac}/release", device_release, methods=["POST"]),
        Route("/devices/{mac}/forget", device_forget, methods=["POST"]),
        Mount("/static", StaticFiles(directory=HERE / "static"), name="static"),
    ]
    return Starlette(routes=routes, middleware=[Middleware(BaseHTTPMiddleware, dispatch=guard)])


async def _as_html(response: Response) -> Response:
    """Fehlertext für htmx: Es setzt ihn als HTML in die Seite, darum maskiert.

    Die Texte nennen Gerätenamen und Antworten der Firewall, beides kommt von außen.
    """
    if not response.headers.get("content-type", "").startswith("text/plain"):
        return response
    parts = [part async for part in response.body_iterator]  # type: ignore[attr-defined]
    return HTMLResponse(escape(b"".join(parts).decode()), status_code=response.status_code)


def _host_allowed(host_header: str, extra: tuple[str, ...]) -> bool:
    """IP-Adressen, localhost und ausdrücklich eingetragene Namen."""
    host = host_header.strip().lower()
    if host.startswith("["):  # [IPv6]:port
        host = host[1 : host.find("]")] if "]" in host else host
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    if not host:
        return False
    if host in {"localhost", "testserver"} or host in extra:
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _same_origin(request: Request) -> bool:
    """POST nur, wenn Origin (oder ersatzweise Referer) zum eigenen Host passt."""
    source = request.headers.get("origin") or request.headers.get("referer")
    if not source:
        return False
    return urlsplit(source).netloc == request.headers.get("host")
