"""Engine: Beobachtungen aus den Adaptern → Inventar aktualisieren → Regeln → Vorfälle."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta

from aluco.i18n import _, ngettext
from aluco.incidents import IncidentService
from aluco.model import (
    STALE_AFTER,
    Device,
    DeviceSighting,
    DnsQuery,
    Event,
    EventKind,
    Finding,
    Incident,
    IncidentStatus,
    address_confirmed,
    held_address_at,
    is_local_name,
    utcnow,
)
from aluco.policy import LIST_RULES, Action, allows
from aluco.rules import (
    DeviceRule,
    DnsContext,
    DnsRule,
    base_domain,
    default_device_rules,
    default_dns_rules,
)
from aluco.store import Store

# Laptop-Agent berichtet alle 10 Min.: Wer in diesem Fenster berichtet hat, ist erreichbar –
# auch wenn das Geräteinventar (NetAlertX) ihn gerade nicht sieht. Sonst kippt der Status
# bei jedem Bericht hin und her ("ist offline" alle 10 Minuten).
AGENT_ONLINE_WINDOW = timedelta(minutes=25)


@dataclass(slots=True)
class RunResult:
    devices_seen: int = 0
    new_devices: int = 0
    queries_seen: int = 0
    queries_unmatched: int = 0  # Client-IP keinem Gerät zuordenbar
    queries_unproven: int = 0  # davon: älter als die belegte Zuordnung der Adresse
    incidents: list[Incident] = field(default_factory=list)  # neu oder aktualisiert
    alerts: list[Incident] = field(default_factory=list)  # neu oder wieder geöffnet → melden


class Engine:
    def __init__(
        self,
        store: Store,
        device_rules: Sequence[DeviceRule] | None = None,
        dns_rules: Sequence[DnsRule] | None = None,
    ) -> None:
        self._store = store
        self._incidents = IncidentService(store)
        self._device_rules = list(device_rules or default_device_rules())
        self._dns_rules = list(dns_rules or default_dns_rules())

    def process(
        self,
        sightings: Iterable[DeviceSighting] = (),
        queries: Iterable[DnsQuery] = (),
        now: datetime | None = None,
        learn_only: bool = False,
    ) -> RunResult:
        """Geräte zuerst, damit DNS-Anfragen neuer Geräte schon zugeordnet werden können.

        ``learn_only``: Inventar übernehmen, aber keine Regeln auswerten – für den ersten
        Lauf, sonst wäre jedes vorhandene Gerät ein "neues Gerät". Domains speichert auch
        dieser Lauf nur für freigegebene Geräte (``policy.allows``).
        """
        now = now or utcnow()
        result = RunResult()
        with self._store.transaction():
            seen = list(sightings)
            claims = _online_claims(seen)
            for s in self._one_per_device(seen, claims):
                self._process_sighting(s, now, result, claims, evaluate=not learn_only)
            self._apply_evidence(seen, claims, now)
            for q in queries:
                self._process_query(q, now, result, evaluate=not learn_only)
            if learn_only and result.new_devices:
                self._store.add_event(
                    Event(
                        id=None,
                        at=now,
                        kind=EventKind.INVENTORY,
                        title=ngettext(
                            "Inventar übernommen: {n} Gerät",
                            "Inventar übernommen: {n} Geräte",
                            result.new_devices,
                        ),
                        detail=_("Erster Lauf – vorhandene Geräte ohne Alarm übernommen"),
                    )
                )
        return result

    def _one_per_device(
        self, sightings: list[DeviceSighting], claims: dict[str, set[str]]
    ) -> list[DeviceSighting]:
        """Je Gerät eine Sichtung, auch wenn mehrere Quellen es melden oder es mehrere Adressen hat.

        Nacheinander verarbeitet, verlöre das Gerät bei jedem Widerspruch kurz seine Adresse,
        und ``ip_since`` begänne in jedem Lauf neu. Online geht vor offline. Was dabei wegfällt,
        wertet ``_apply_evidence`` aus.
        """
        by_mac: dict[str, list[tuple[int, DeviceSighting]]] = {}
        for i, s in enumerate(sightings):
            by_mac.setdefault(s.mac, []).append((i, s))
        merged = []
        for mac, all_seen in by_mac.items():
            if len(all_seen) == 1:
                merged.append(all_seen[0])
                continue
            states = {s.online for _i, s in all_seen}
            online = True if True in states else False if False in states else None
            valid = [(i, s) for i, s in all_seen if online is not True or s.online]
            ip = self._choose_address(mac, [s for _i, s in valid if s.ip], claims)
            position, chosen = [(i, s) for i, s in valid if s.ip == ip][-1]
            hostnames = [s.hostname for _i, s in all_seen if s.hostname]
            vendors = [s.vendor for _i, s in all_seen if s.vendor]
            chosen = replace(
                chosen,
                at=max(s.at for _i, s in valid if s.ip == ip),
                online=online,
                hostname=hostnames[-1] if hostnames else None,
                vendor=vendors[0] if vendors else None,
            )
            merged.append((position, chosen))
        merged.sort(key=lambda entry: entry[0])
        return [s for _i, s in merged]

    def _choose_address(
        self, mac: str, seen: list[DeviceSighting], claims: dict[str, set[str]]
    ) -> str | None:
        """Die letzte Quelle entscheidet. Nennt sie mehrere Adressen, bleibt die bisherige, außer
        das Gerät hat gerade eine andere übernommen. Fehlt die bisherige oder ist das Gerät
        getrennt, zählt die Adresse, die eine andere Quelle bestätigt."""
        if not seen:
            return None
        source = seen[-1].source
        named = [s.ip for s in seen if s.ip and s.source == source]
        elsewhere = {s.ip for s in seen if s.source != source}
        confirmed = [ip for ip in named if ip in elsewhere]
        known = self._store.device(mac)
        if known is None or known.ip not in named:
            return (confirmed or named)[-1]
        if known.ip in elsewhere:
            return known.ip  # eine weitere Adresse ist dann nur zusätzlich, z. B. stellvertretend
        blocks = self._store.blocks()
        if confirmed and mac in blocks:
            return confirmed[-1]  # getrennt: Die Sperre soll der neuen Adresse sofort folgen
        blocked = {block["ip"] for other, block in blocks.items() if other != mac}
        for ip in reversed(named):
            holder = self._store.device_by_ip(ip)
            taken = holder is not None and holder.mac != mac
            if (taken or ip in blocked) and not claims.get(ip, set()) - {mac}:
                return ip  # übernommen: Kein anderes Gerät nennt sie noch
        return known.ip

    def _apply_evidence(
        self, sightings: list[DeviceSighting], claims: dict[str, set[str]], now: datetime
    ) -> None:
        """Was das Inventar über Adressen sagt, die ein Gerät jetzt nicht (mehr) hält."""
        for s in sightings:
            if not s.ip:
                continue
            holder = self._store.device_by_ip(s.ip)
            if holder is None or holder.mac == s.mac:
                continue
            if s.online is not False:
                # Zweite Adresse eines Geräts: Wer sie bisher hatte und nicht mehr nennt, ist weg.
                if s.online and holder.mac not in claims.get(s.ip, set()):
                    self._store.release_ip(s.ip, s.mac, s.at)
                continue
            if holder.online is False:
                continue
            # Das andere Gerät ist offline, hatte die Adresse aber bis zu dieser Sichtung. Wie
            # lange danach noch, ist offen: Belegt ist sie erst wieder ab der jetzigen Sichtung.
            if holder.ip_since is not None and holder.ip_since < s.at:
                back = min(holder.last_seen, now)
                since = back if back > s.at else now
                self._store.save_device(replace(holder, ip_since=since))
            noted = self._store.former_ip_at(s.mac)
            if noted is None or noted < s.at:
                self._store.note_former_ip(s.mac, s.ip, s.at)  # schützt vor dem Trennen

    def _process_sighting(
        self,
        s: DeviceSighting,
        now: datetime,
        result: RunResult,
        claims: dict[str, set[str]],
        *,
        evaluate: bool,
    ) -> None:
        result.devices_seen += 1
        known = self._store.device(s.mac)
        if evaluate:
            for rule in self._device_rules:
                for finding in rule.check(s, known):
                    self._ingest(finding, now, result)
        if (
            s.online is False
            and s.ip
            and (claims.get(s.ip, set()) - {s.mac} or self._online_holder(s.ip, s.mac))
        ):
            # Die Quelle nennt für ein Gerät, das offline ist, nur die letzte bekannte Adresse.
            # Die nimmt sie dem Gerät nicht weg, das sie jetzt benutzt.
            s = replace(s, ip=None)
        if known is None:
            result.new_devices += 1
            device = Device(
                mac=s.mac,
                first_seen=s.at,
                last_seen=s.at,
                ip=s.ip,
                hostname=s.hostname,
                vendor=s.vendor,
                online=s.online,
            )
        else:
            device = known.seen(s.at, ip=s.ip, hostname=s.hostname)
            if known.ip and device.ip != known.ip:
                self._store.note_former_ip(known.mac, known.ip, s.at)
            if s.vendor and not device.vendor:
                device = replace(device, vendor=s.vendor)
            online = s.online
            if online is False and self._agent_reported_recently(s.mac, now):
                # Der Agent meldet sich noch – keine Offline-Meldung. DNS-Anfragen schützt
                # weiter model.STALE_AFTER: "zuletzt gesehen" kommt nur aus dem Netz, nie vom Agent.
                online = True
            if online is not None:
                device = replace(device, online=online)
                if known.online is not None and known.online != online:
                    self._store.add_event(
                        Event(
                            id=None,
                            at=now,
                            kind=EventKind.DEVICE_ONLINE if online else EventKind.DEVICE_OFFLINE,
                            title=_("{label} ist online", label=device.label)
                            if online
                            else _("{label} ist offline", label=device.label),
                            device_mac=device.mac,
                        )
                    )
        device = replace(device, ip_since=_held_since(known, device, s, now))
        if device.ip:
            self._store.release_ip(device.ip, device.mac, s.at)
        self._store.save_device(device)

    def _online_holder(self, ip: str, mac: str) -> Device | None:
        """Das andere Gerät, das ``ip`` hält und nicht offline ist."""
        holder = self._store.device_by_ip(ip)
        if holder is None or holder.mac == mac or holder.online is False:
            return None
        return holder

    def _agent_reported_recently(self, mac: str, now: datetime) -> bool:
        agent = self._store.agent(mac)
        last = agent["last_report_at"] if agent else None
        return isinstance(last, datetime) and now - last <= AGENT_ONLINE_WINDOW

    def _process_query(
        self, q: DnsQuery, now: datetime, result: RunResult, *, evaluate: bool
    ) -> None:
        result.queries_seen += 1
        device = self._store.device_by_ip(q.client_ip)
        # Nur sicher zuordnen: Ein Gerät, das offline ist oder lange nicht gesehen wurde,
        # hat die IP womöglich schon abgegeben (DHCP) – z. B. an ein Firmengerät. Und vor
        # ``ip_since`` hielt sie womöglich ein anderes (Rückstand nach einem AdGuard-Ausfall).
        if device is not None and not held_address_at(device, q.at):
            if address_confirmed(device, q.at):
                result.queries_unproven += 1
            device = None
        if device is None:
            result.queries_unmatched += 1
            self._store.count_query("", None, q.at, q.blocked)  # nur Gesamtzahl, ohne Domain
            return
        capture = allows(device, Action.DNS_CAPTURE)
        if not capture and not allows(device, Action.LIST_CHECK):
            # Nicht eingestuft oder Firmengerät: nur passiv – weder Auswertung noch Statistik.
            return
        if is_local_name(q.domain):
            # Reverse-DNS/mDNS/Router-Namen: nur zählen, nie als Domain auswerten.
            if capture:
                self._store.count_query(device.mac, None, q.at, q.blocked)
            return
        domain = base_domain(q.domain)
        first_time = False
        if capture:
            first_time = self._store.record_domain(device.mac, domain, q.at)
            self._store.count_query(device.mac, domain, q.at, q.blocked)
        if not evaluate:
            return
        ctx = DnsContext(
            device=device,
            query=q,
            domain=domain,
            first_time_for_device=first_time,
            now=now,
            # Nur für die seltene erste Anfrage einer Domain nachschlagen.
            baseline_since=self._store.first_domain_at(device.mac) if first_time else None,
        )
        for rule in self._dns_rules:
            if not capture and rule.name not in LIST_RULES:
                continue  # Gast: nur Listentreffer, nichts wird gespeichert
            for finding in rule.check(ctx):
                self._ingest(finding, now, result)

    def _ingest(self, finding: Finding, now: datetime, result: RunResult) -> None:
        before = self._store.incident_by_fingerprint(finding.fingerprint)
        incident = self._incidents.ingest(finding, at=now)
        if incident is None:
            return  # Einstufung lässt den Vorfall nicht zu
        result.incidents.append(incident)
        if before is None or before.status is IncidentStatus.RESOLVED:
            result.alerts.append(incident)
            self._store.add_event(
                Event(
                    id=None,
                    at=now,
                    kind=EventKind.INCIDENT,
                    title=incident.title,
                    device_mac=incident.device_mac,
                    detail=_("Vorfall wieder geöffnet") if before else _("Neuer Vorfall"),
                    severity=incident.severity,
                )
            )


def _online_claims(sightings: list[DeviceSighting]) -> dict[str, set[str]]:
    """Adresse → Geräte, bei denen das Inventar sie in diesem Lauf nennt (außer offline)."""
    claims: dict[str, set[str]] = {}
    for s in sightings:
        if s.ip and s.online is not False:
            claims.setdefault(s.ip, set()).add(s.mac)
    return claims


def _held_since(
    known: Device | None, device: Device, s: DeviceSighting, now: datetime
) -> datetime | None:
    """Seit wann ``device`` seine Adresse ohne Unterbrechung hält (``None`` = nicht belegt).

    Beginnt neu bei neuer Adresse, nach einer Offline-Phase und nach einer Lücke zwischen zwei
    Sichtungen, in der die Adresse unbemerkt ein anderes Gerät gehabt haben kann.
    """
    if not device.ip or device.online is False:
        return None
    seen_at = min(s.at, now)  # die Uhr der Quelle kann vorgehen
    if known is None:
        return seen_at
    if (
        known.ip == device.ip
        and known.ip_since is not None
        and s.at - known.last_seen <= STALE_AFTER
    ):
        return known.ip_since
    if s.online is False:
        return None  # nur der Agent meldet sich noch, die Adresse belegt er nicht
    # Ohne neuere Sichtung ist die Adresse erst ab jetzt belegt.
    return seen_at if s.at > known.last_seen else now
