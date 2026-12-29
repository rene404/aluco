"""Ein Durchlauf: Datenquellen abfragen → Engine → aufräumen → melden."""

from __future__ import annotations

import logging
import shutil
import urllib.error
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from aluco import agent_silence, dns_silence
from aluco.adapters.base import AdapterError, DeviceSource, DnsSource
from aluco.ai import AssessmentError, Assessor, assess_incident, may_assess
from aluco.config import Config, FirewallSettings, Network, in_networks, plain_ip
from aluco.engine import Engine, RunResult
from aluco.health import Problem, check_sources
from aluco.i18n import _
from aluco.model import (
    OPEN_STATUSES,
    AiState,
    DeviceSighting,
    DnsQuery,
    Event,
    EventKind,
    Incident,
    Severity,
    utcnow,
)
from aluco.notify import Notifier, TextSender, deliver_pending
from aluco.nrd import NewlyRegistered
from aluco.quarantine import Blocker, resync
from aluco.report import REPORT_CURSOR, Schedule, build_report
from aluco.store import Store
from aluco.threatintel import ThreatIntel

log = logging.getLogger(__name__)


# Verlauf für die Regel-Qualität: ohne Kennungen, darum länger als die Vorfälle selbst.
HISTORY_RETENTION = timedelta(days=400)
MIN_FREE_BYTES = 1024**3  # 1 GiB
MIN_FREE_RATIO = 0.05
# KI-Vorbewertung (#116): so oft versuchen, danach aufgeben (bei Bedarf von Hand im Dashboard).
MAX_AI_ATTEMPTS = 3


def disk_warning(path: Path) -> str | None:
    """Warnung, wenn auf dem Datenträger der Daten weniger als 1 GiB bzw. 5 % frei sind."""
    try:
        usage = shutil.disk_usage(path)
    except OSError:
        return None
    if usage.free < MIN_FREE_BYTES or usage.free < usage.total * MIN_FREE_RATIO:
        free_gb = usage.free / 1024**3
        return f"nur noch {free_gb:.1f} GB frei ({usage.free / usage.total:.0%})"
    return None


@dataclass(slots=True)
class RunSummary:
    result: RunResult
    learn_only: bool
    errors: list[str] = field(default_factory=list)
    purged: int = 0
    notified: int = 0
    notify_failed: int = 0
    assessed: int = 0
    ai_errors: list[str] = field(default_factory=list)
    report_sent: bool = False


class Runner:
    def __init__(
        self,
        store: Store,
        device_sources: list[DeviceSource],
        dns_sources: list[DnsSource],
        notifier: Notifier | None = None,
        notify_min_severity: Severity = Severity.MEDIUM,
        retention: timedelta = timedelta(days=30),
        engine: Engine | None = None,
        assessor: Assessor | None = None,
        ai_max_per_run: int = 5,
        threat_intel: ThreatIntel | None = None,
        nrd: NewlyRegistered | None = None,
        report: tuple[Schedule, TextSender] | None = None,
        disk_path: Path | None = None,
        blocker: Blocker | None = None,
        source_alert_after: timedelta = timedelta(minutes=30),
        exclude_nets: tuple[Network, ...] = (),
        dns_silent_after: timedelta | None = None,
        agent_silent_after: timedelta | None = None,
    ) -> None:
        self._exclude = exclude_nets
        self._dns_silent_after = dns_silent_after
        self._agent_silent_after = agent_silent_after
        self._source_alert_after = source_alert_after
        self._intel = threat_intel
        self._nrd = nrd
        self._report = report
        self._disk_path = disk_path
        self._blocker = blocker
        self._assessor = assessor
        self._ai_max = ai_max_per_run
        self._store = store
        self._device_sources = device_sources
        self._dns_sources = dns_sources
        self._notifier = notifier
        self._min_severity = notify_min_severity
        self._retention = retention
        self._engine = engine or Engine(store)

    def run_once(self, now: datetime | None = None) -> RunSummary:
        now = now or utcnow()
        errors: list[str] = []
        if self._intel is not None:
            errors += self._intel.refresh(now)  # Listen aktuell halten (Fehler: alte weiter)
        if self._nrd is not None:
            errors += self._nrd.refresh(now)
        if self._disk_path is not None:
            warning = disk_warning(self._disk_path)
            if warning:
                errors.append(f"speicher: {warning}")

        # Für die aktive Meldung (#111): nur die Quellen, von denen die Auswertung lebt.
        problems: dict[str, Problem] = {}
        incomplete: list[str] = []

        def failed(name: str, e: AdapterError) -> None:
            problems[name] = Problem.AUTH if e.auth else Problem.DOWN
            hint = _("Anmeldung abgelehnt – Token oder Passwort prüfen") if e.auth else ""
            errors.append(f"{name}: {hint} ({e})" if hint else f"{name}: {e}")

        sightings: list[DeviceSighting] = []
        for device_source in self._device_sources:
            try:
                sightings.extend(device_source.fetch_sightings())
            except AdapterError as e:
                failed(device_source.name, e)

        queries: list[DnsQuery] = []
        new_cursors: dict[str, str] = {}
        for dns_source in self._dns_sources:
            since_raw = self._store.cursor(dns_source.name)
            since = datetime.fromisoformat(since_raw) if since_raw else None
            try:
                fetched = dns_source.fetch_queries(since)
            except AdapterError as e:
                failed(dns_source.name, e)
                continue
            if getattr(dns_source, "incomplete", False):
                problems.setdefault(dns_source.name, Problem.INCOMPLETE)
                incomplete.append(dns_source.name)
            queries.extend(fetched)
            if fetched:
                new_cursors[dns_source.name] = max(q.at for q in fetched).isoformat()

        # Ausgeschlossene Netze vor der Engine verwerfen: kein Inventar, keine DNS-Daten.
        online_excluded: dict[str, set[str]] = {}
        if self._exclude:
            online_excluded = self._online_at_blocked(
                [s for s in sightings if self._excluded(s.ip)]
            )
            sightings = [s for s in sightings if not self._excluded(s.ip)]
            queries = [q for q in queries if not self._excluded(q.client_ip)]

        # Erster Lauf (leeres Inventar): nur lernen, sonst ist jedes Gerät "neu".
        learn_only = not self._store.devices()
        result = self._engine.process(sightings, queries, now=now, learn_only=learn_only)
        dns_ok = bool(self._dns_sources) and not any(s.name in problems for s in self._dns_sources)
        if self._dns_silent_after and dns_ok and not learn_only:
            self._check_dns_silence(now, result)
        with self._store.transaction():
            silent = agent_silence.check(self._store, now, self._agent_silent_after)
            self._announce(silent.opened, now, result)

        # Lesepositionen erst nach erfolgreicher Verarbeitung weiterschieben.
        for source, position in new_cursors.items():
            self._store.set_cursor(source, position)

        if self._blocker is not None:
            try:
                sync = resync(
                    self._store,
                    self._blocker,
                    exclude_nets=self._exclude,
                    online_excluded=online_excluded,
                )
                for change in sync.moved:
                    log.info("Getrenntes Gerät mit neuer IP nachgeführt: %s", change)
                for change in sync.released:
                    log.info("Sperre aufgehoben, Adresse neu vergeben: %s", change)
                for change in sync.renewed:
                    log.info("Sperre war nicht mehr wirksam, neu eingetragen: %s", change)
                for title in sync.warnings:
                    log.warning("Quarantäne: %s", title)
                if sync.failed:
                    text = _("{n} Sperren ließen sich nicht prüfen", n=sync.failed)
                    failed("opnsense", AdapterError(text))
                sender = self._source_sender()
                if (sync.warnings or sync.released) and sender is not None:
                    # Ohne Gerätenamen – Details stehen in der Chronik (auch bei MINIMAL).
                    try:
                        sender.send_text(
                            _("Aluco: Abweichung bei einer Gerätesperre"),
                            _("Details in der Chronik."),
                            "5" if sync.urgent else "3",
                        )
                    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
                        log.warning("Meldung zur Quarantäne nicht gesendet: %s", e)
            except AdapterError as e:
                failed("opnsense", e)

        # Für das Dashboard: wann lief Aluco zuletzt, welche Quellen fehlten?
        self._record_source_changes(errors, now)
        self._record_incomplete(incomplete, now)
        self._store.set_cursor("runner:last_run", now.isoformat())
        self._store.set_cursor("runner:last_errors", "\n".join(errors))
        self._store.set_cursor("runner:last_incomplete", "\n".join(incomplete))
        check_sources(self._store, problems, now, self._source_sender(), self._source_alert_after)

        summary = RunSummary(result=result, learn_only=learn_only, errors=errors)
        cutoff = now - self._retention
        summary.purged = self._store.purge_closed_incidents(older_than=cutoff)
        self._store.purge_events(older_than=cutoff)
        self._store.purge_stats(older_than=cutoff)
        self._store.purge_host_items(older_than=cutoff)
        self._store.purge_agent_traffic(older_than=cutoff)
        self._store.purge_history(older_than=now - HISTORY_RETENTION)

        # KI-Vorbewertung aller vorgemerkten Vorfälle – auch aus Agent-Berichten (#116).
        # Erstversuche vor dem Push, damit die Meldung die Bewertung enthält; Wiederholungen
        # erst danach, damit ein hakender Dienst die Meldung nicht immer wieder aufhält.
        first, retries = self._pending_assessments()
        budget = self._assess(first, now, summary, self._ai_max)
        # Alle vorgemerkten Meldungen – auch aus Agent-Berichten und früheren Fehlversuchen.
        delivery = deliver_pending(self._store, self._notifier, self._min_severity, now)
        summary.notified, summary.notify_failed = delivery.sent, delivery.failed
        self._assess(retries, now, summary, budget)

        summary.report_sent = self._weekly_report(now)

        for err in errors:
            log.warning("Datenquelle nicht erreichbar: %s", err)
        log.info(
            "Lauf%s: %d Geräte (%d neu), %d DNS-Anfragen (%d ohne Gerät), "
            "%d Vorfälle aktualisiert, %d gemeldet",
            " (Lernmodus)" if learn_only else "",
            result.devices_seen,
            result.new_devices,
            result.queries_seen,
            result.queries_unmatched,
            len(result.incidents),
            summary.notified,
        )
        if result.queries_unproven:
            log.info(
                "%d DNS-Anfragen nicht zugeordnet: Wer die Adresse damals hielt, ist nicht belegt",
                result.queries_unproven,
            )
        return summary

    def _weekly_report(self, now: datetime) -> bool:
        """Wochenbericht senden, wenn fällig. Beim ersten Lauf nur den Startpunkt merken."""
        if self._report is None:
            return False
        schedule, sender = self._report
        raw = self._store.cursor(REPORT_CURSOR)
        if raw is None:
            self._store.set_cursor(REPORT_CURSOR, now.isoformat())
            return False
        if not schedule.is_due(now, datetime.fromisoformat(raw)):
            return False
        report = build_report(self._store, end=now)
        # Auch bei Fehlern als erledigt merken – sonst käme jeder Lauf erneut.
        self._store.set_cursor(REPORT_CURSOR, now.isoformat())
        try:
            sender.send_text(f"Aluco: {report.headline}", report.text())
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            log.warning("Wochenbericht nicht gesendet: %s", e)
            return False
        log.info("Wochenbericht gesendet: %s", report.headline)
        return True

    def _check_dns_silence(self, now: datetime, result: RunResult) -> None:
        """#82: Gerät fragt nicht mehr über AdGuard an – Hinweis auf DNS-Umgehung."""
        assert self._dns_silent_after is not None  # noqa: S101 – vom Aufrufer geprüft
        with self._store.transaction():
            silence = dns_silence.check(self._store, now, self._dns_silent_after)
            self._announce(silence.opened, now, result)
        if silence.skipped:
            log.debug("DNS-Stille nicht geprüft: Lücke in den AdGuard-Daten")

    def _announce(self, opened: list[Incident], now: datetime, result: RunResult) -> None:
        """Neue Vorfälle, die nicht aus der Engine kommen, in Ergebnis und Chronik aufnehmen."""
        for incident in opened:
            result.incidents.append(incident)
            result.alerts.append(incident)
            self._store.add_event(
                Event(
                    id=None,
                    at=now,
                    kind=EventKind.INCIDENT,
                    title=incident.title,
                    device_mac=incident.device_mac,
                    detail=_("Neuer Vorfall"),
                    severity=incident.severity,
                )
            )

    def _excluded(self, ip: str | None) -> bool:
        return in_networks(ip, self._exclude)

    def _online_at_blocked(self, dropped: list[DeviceSighting]) -> dict[str, set[str]]:
        """Wer ist in ausgenommenen Netzen mit einer *gesperrten* Adresse online?

        Nur für den Abgleich der Sperren und nur im Speicher: Diese MAC-Adressen werden weder
        gespeichert noch protokolliert. Ohne ``online=True`` ist es nur die letzte bekannte
        Adresse und beweist nichts.
        """
        if self._blocker is None or not dropped:
            return {}
        blocks = self._store.blocks().values()
        wanted = {plain_ip(str(b[k])) for b in blocks for k in ("ip", "other_ip") if b[k]}
        online: dict[str, set[str]] = {}
        for s in dropped:
            ip = plain_ip(s.ip)
            if s.online is True and ip is not None and ip in wanted:
                online.setdefault(ip, set()).add(s.mac)
        return online

    def _pending_assessments(
        self,
    ) -> tuple[list[tuple[Incident, int]], list[tuple[Incident, int]]]:
        """Vorgemerkte Bewertungen, getrennt in Erstversuche und Wiederholungen.

        Ohne KI und für nicht mehr offene Vorfälle: als übersprungen abhaken – sonst käme nach
        dem Einschalten der KI eine Welle alter Bewertungen.
        """
        first: list[tuple[Incident, int]] = []
        retries: list[tuple[Incident, int]] = []
        for incident, attempts in self._store.pending_assessments():
            if incident.id is None:
                continue
            if self._assessor is None or incident.status not in OPEN_STATUSES:
                self._store.set_ai(incident.id, AiState.SKIPPED)
                continue
            device = self._store.device(incident.device_mac) if incident.device_mac else None
            if not may_assess(device, incident.rule):
                # Seit dem Vormerken herabgestuft oder nie freigegeben: endgültig abhaken,
                # sonst verbraucht der Eintrag in jedem Lauf das Kontingent.
                self._store.set_ai(incident.id, AiState.SKIPPED)
                continue
            (retries if attempts else first).append((incident, attempts))
        return first, retries

    def _assess(
        self,
        pending: list[tuple[Incident, int]],
        now: datetime,
        summary: RunSummary,
        budget: int,
    ) -> int:
        """Vorfälle vorbewerten – zusammen höchstens ``ai_max_per_run`` pro Lauf (Kosten).

        Gibt das verbleibende Kontingent zurück. Fehlversuche bleiben vorgemerkt, bis
        ``MAX_AI_ATTEMPTS`` erreicht ist.
        """
        if self._assessor is None:
            return budget
        for incident, attempts in pending:
            if budget <= 0:
                break
            if incident.id is None:
                continue
            budget -= 1
            try:
                a = assess_incident(self._store, self._assessor, incident.id, now)
            except KeyError:
                continue  # inzwischen gelöscht
            except AssessmentError as e:
                summary.ai_errors.append(str(e))
                attempts += 1
                state = AiState.FAILED if attempts >= MAX_AI_ATTEMPTS else AiState.PENDING
                self._store.set_ai(incident.id, state, attempts)
                log.warning(
                    "KI-Vorbewertung von Vorfall %s fehlgeschlagen (Versuch %d/%d): %s",
                    incident.id, attempts, MAX_AI_ATTEMPTS, e,
                )  # fmt: skip
                continue
            if a is None:
                self._store.set_ai(incident.id, AiState.SKIPPED)  # Gerät nicht freigegeben
            else:
                summary.assessed += 1  # save_assessment hat sie schon abgehakt
        return budget

    def _source_sender(self) -> TextSender | None:
        """Quellen-Meldungen gehen über denselben Push-Dienst wie die Vorfälle."""
        send_text = getattr(self._notifier, "send_text", None)
        return self._notifier if callable(send_text) else None  # type: ignore[return-value]

    def _record_incomplete(self, names: list[str], now: datetime) -> None:
        for name in names:
            self._store.add_event(
                Event(
                    id=None,
                    at=now,
                    kind=EventKind.SOURCE,
                    title=_("Daten von {name} unvollständig", name=name),
                    detail=_("Seitenlimit erreicht – ältere Einträge fehlen"),
                    tag="source_incomplete",
                    subject=name,
                )
            )

    def _record_source_changes(self, errors: list[str], now: datetime) -> None:
        """Nur Wechsel in die Chronik: Quelle fällt aus bzw. ist wieder erreichbar."""
        before = {
            e.split(":", 1)[0]
            for e in (self._store.cursor("runner:last_errors") or "").split("\n")
            if e
        }
        after = {e.split(":", 1)[0] for e in errors}
        for name in sorted(after - before):
            detail = next(e for e in errors if e.startswith(name + ":"))
            disk = name == "speicher"
            self._store.add_event(
                Event(
                    id=None,
                    at=now,
                    kind=EventKind.SOURCE,
                    title=_("Speicherplatz knapp")
                    if disk
                    else _("{name} nicht erreichbar", name=name),
                    detail=detail,
                    tag="disk_low" if disk else "source_down",
                    subject="" if disk else name,
                )
            )
        for name in sorted(before - after):
            disk = name == "speicher"
            self._store.add_event(
                Event(
                    id=None,
                    at=now,
                    kind=EventKind.SOURCE,
                    title=_("Speicherplatz wieder ausreichend")
                    if disk
                    else _("{name} wieder erreichbar", name=name),
                    tag="disk_ok" if disk else "source_up",
                    subject="" if disk else name,
                )
            )


def build_runner(cfg: Config, store: Store) -> Runner:
    """Runner aus der Konfiguration zusammenbauen."""
    from aluco.adapters.adguard import AdGuardHome
    from aluco.adapters.base import HttpJsonClient
    from aluco.adapters.netalertx import NetAlertX
    from aluco.notify import NtfyNotifier

    device_sources: list[DeviceSource] = []
    dns_sources: list[DnsSource] = []
    if cfg.netalertx_url:
        client = HttpJsonClient(cfg.netalertx_url, bearer_token=cfg.netalertx_token)
        device_sources.append(NetAlertX(client))
    firewall = build_firewall(cfg.firewall.with_data_dir(cfg.db_path.parent))
    if firewall is not None and cfg.firewall.arp:
        device_sources.append(firewall)
    if firewall is not None and not cfg.firewall.can_write:
        log.warning(
            "OPNsense: nur lesen – Aluco sperrt und gibt nichts frei und gleicht keine Sperren ab "
            "(ALUCO_FIREWALL_WRITE=true schaltet das ein)"
        )
    if not cfg.firewall.can_write and (blocks := store.blocks()):
        # Ohne Abgleich bemerkt Aluco nicht, wenn ein anderes Gerät eine gesperrte IP bekommt.
        log.error(
            "%d Sperre(n) in der Datenbank werden nicht abgeglichen: Bekommt ein anderes Gerät "
            "eine gesperrte IP, sind auch dessen neue IPv4-Verbindungen gesperrt, ohne Meldung. "
            "%s setzen und die Sperren freigeben.",
            len(blocks),
            "ALUCO_FIREWALL_WRITE=true"
            if cfg.firewall.enabled
            else "OPNSENSE_* und ALUCO_FIREWALL_WRITE=true",
        )
    # Sichtbar machen, ob die Einstellung ankommt – ohne die Netze selbst zu nennen.
    if cfg.exclude_nets:
        log.info("%d Netz(e) ausgenommen (ALUCO_EXCLUDE_NETS)", len(cfg.exclude_nets))
    if cfg.adguard_url:
        client = HttpJsonClient(cfg.adguard_url, cfg.adguard_user, cfg.adguard_password)
        dns_sources.append(AdGuardHome(client))
    notifier = (
        NtfyNotifier(cfg.ntfy_url, cfg.ntfy_token, minimal=cfg.notify_minimal)
        if cfg.ntfy_url
        else None
    )
    from aluco.nrd import parse_allow, parse_nrd_feeds
    from aluco.rules import KnownBadDomainRule, NewlyRegisteredDomainRule, default_dns_rules
    from aluco.threatintel import parse_feeds

    feeds = parse_feeds(cfg.threat_feeds)
    intel = ThreatIntel(feeds, cache_dir=cfg.db_path.parent / "threatintel") if feeds else None
    nrd_feeds = parse_nrd_feeds(cfg.nrd_feeds)
    nrd = (
        NewlyRegistered(
            nrd_feeds, cache_dir=cfg.db_path.parent / "nrd", allow=parse_allow(cfg.nrd_allow)
        )
        if nrd_feeds
        else None
    )
    dns_rules = [
        *default_dns_rules(),
        *([KnownBadDomainRule(intel)] if intel else []),
        *([NewlyRegisteredDomainRule(nrd, threats=intel)] if nrd else []),
    ]
    from aluco.ai import build_assessor

    assessor = build_assessor(cfg.ai)
    return Runner(
        store,
        device_sources,
        dns_sources,
        notifier=notifier,
        notify_min_severity=cfg.notify_min_severity,
        retention=timedelta(days=cfg.retention_days),
        assessor=assessor,
        ai_max_per_run=cfg.ai.max_per_run,
        threat_intel=intel,
        nrd=nrd,
        report=(
            (Schedule(cfg.report_weekday, cfg.report_hour, cfg.timezone), notifier)
            if notifier is not None and cfg.report_enabled
            else None
        ),
        engine=Engine(store, dns_rules=dns_rules),
        disk_path=cfg.db_path.parent,
        blocker=firewall if cfg.firewall.can_write else None,
        source_alert_after=timedelta(minutes=cfg.source_alert_minutes),
        exclude_nets=cfg.exclude_nets,
        dns_silent_after=(timedelta(hours=cfg.dns_silent_hours) if cfg.dns_silent_hours else None),
        agent_silent_after=(
            timedelta(hours=cfg.agent_silent_hours) if cfg.agent_silent_hours else None
        ),
    )


def build_firewall(fw: FirewallSettings) -> Any:
    """OPNsense-Adapter aus der Konfiguration, oder ``None``."""
    if not fw.enabled:
        return None
    from aluco.adapters.opnsense import OPNsense, OPNsenseClient
    from aluco.filelock import FileLock

    client = OPNsenseClient(
        fw.url or "",
        fw.key or "",
        fw.secret or "",
        ca_file=fw.ca_file,
        cert_sha256=fw.cert_sha256,
    )
    if fw.can_write and fw.data_dir is None:
        raise ValueError("Schreiben in die Firewall braucht den Datenordner für die Sperre")
    lock = FileLock(fw.data_dir / "firewall.lock") if fw.data_dir else None
    return OPNsense(client, alias=fw.alias, lock=lock)
