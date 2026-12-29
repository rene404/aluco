# ruff: noqa: E501 – Schlüssel sind die vollständigen deutschen Texte
"""Englische Übersetzung der Oberfläche (#29). Schlüssel = deutscher Text (siehe aluco.i18n).

Neue Texte hier ergänzen; ``tests/test_i18n.py`` meldet fehlende und überzählige Einträge.
"""

EN: dict[str, str] = {
    # --- Datum und Zeit ---------------------------------------------------------------
    "%d.%m. %H:%M": "%b %d, %H:%M",
    "%d.%m.%Y": "%Y-%m-%d",
    "%d.%m.%Y %H:%M": "%Y-%m-%d %H:%M",
    "< 1 Min.": "< 1 min",
    "{n} Min.": "{n} min",
    "{n} Std.": "{n} h",
    "{n} Tage": "{n} days",
    "7 Tage": "7 days",
    "gerade eben": "just now",
    "vor {n} Min.": "{n} min ago",
    "vor {n} Std.": "{n} h ago",
    "gestern {time}": "yesterday {time}",
    "heute": "today",
    "Mo": "Mon",
    "Di": "Tue",
    "Mi": "Wed",
    "Do": "Thu",
    "Fr": "Fri",
    "Sa": "Sat",
    "So": "Sun",
    "seit {when}": "since {when}",
    "{n}× seit {when}": "{n}× since {when}",
    "{n}× an/ab seit {when}": "{n}× on/off since {when}",
    # --- Allgemein, Navigation ------------------------------------------------------
    "Hausradar für dein Netz": "Home radar for your network",
    "Hauptnavigation": "Main navigation",
    "Übersicht": "Overview",
    "Vorfälle": "Incidents",
    "Geräte": "Devices",
    "Gerät": "Device",
    "Regeln": "Rules",
    "Gerät, IP oder MAC suchen": "Search device, IP or MAC",
    "Geräte suchen": "Search devices",
    "Abmelden": "Sign out",
    "Anmelden": "Sign in",
    "Passwort": "Password",
    "Passwort falsch.": "Wrong password.",
    "Zu viele Versuche. Bitte später erneut.": "Too many attempts. Please try again later.",
    "{n} offen": "{n} open",
    "Alle": "All",
    "Alles": "Everything",
    "alle": "all",
    "Offen": "Open",
    "Ignoriert": "Ignored",
    "Erledigt": "Resolved",
    "System": "System",
    "Zeitraum": "Period",
    "Notiz": "Note",
    "Name": "Name",
    "Speichern": "Save",
    "Gespeichert.": "Saved.",
    "Keine.": "None.",
    "keine": "none",
    "Noch keine.": "None yet.",
    "Noch keine Daten.": "No data yet.",
    "Noch keine Ereignisse.": "No events yet.",
    "unbekannt": "unknown",
    "ok": "ok",
    "online": "online",
    "offline": "offline",
    "{n} online": "{n} online",
    "{n} offline": "{n} offline",
    "an": "on",
    "aus": "off",
    "lokal": "local",
    "neu": "new",
    "auto": "auto",
    # --- Schweregrad, Status, Aktionen, Stufen -------------------------------------
    "Info": "Info",
    "niedrig": "low",
    "mittel": "medium",
    "hoch": "high",
    "kritisch": "critical",
    "in Prüfung": "investigating",
    "ignoriert": "ignored",
    "getrennt": "disconnected",
    "erledigt": "resolved",
    "Prüfen": "Investigate",
    "Ignorieren": "Ignore",
    "Wieder öffnen": "Reopen",
    "bekannt": "known",
    "Bekannt": "Known",
    "Unbekannt": "Unknown",
    "IoT": "IoT",
    "Gast": "Guest",
    "Firma": "Company",
    # --- KI ---------------------------------------------------------------------------
    "harmlos": "harmless",
    "beobachten": "keep an eye on",
    "verdächtig": "suspicious",
    "als erledigt markieren": "mark as resolved",
    "ignorieren": "ignore",
    "genauer prüfen": "take a closer look",
    "sperren (sobald die Firewall eingebunden ist)": "block (once the firewall is connected)",
    "KI-Einschätzung": "AI assessment",
    "KI-Einschätzung anfordern": "Request AI assessment",
    "Neu bewerten": "Assess again",
    "Noch keine Einschätzung.": "No assessment yet.",
    "Risiko {risk} · Empfehlung: {action}": "Risk {risk} · Recommendation: {action}",
    "Vorschlag, keine Entscheidung": "Suggestion, not a decision",
    "Gesendet werden nur Regel, Stufe, Hersteller und ggf. die Domain – kein Name, keine IP/MAC.": (
        "Only the rule, trust level, vendor and, if relevant, the domain are sent – "
        "no name, no IP/MAC."
    ),
    "KI-Vorbewertung ist nicht aktiviert": "AI pre-assessment is not enabled",
    "Dieses Gerät ist nicht für die KI-Bewertung freigegeben.": (
        "This device is not released for AI assessment."
    ),
    # --- Regeln -----------------------------------------------------------------------
    "Neues Gerät": "New device",
    "Neue Domain (IoT)": "New domain (IoT)",
    "Schad-Domain": "Malicious domain",
    "Neu registrierte Domain": "Newly registered domain",
    "Laptop: neuer offener Port": "Laptop: new open port",
    "Laptop: neuer Autostart": "Laptop: new autostart",
    "Laptop: Fern-Anmeldung": "Laptop: remote login",
    "Laptop: viel Upload": "Laptop: large upload",
    "Keine DNS-Anfragen mehr": "No more DNS queries",
    "Laptop: DNS an AdGuard vorbei": "Laptop: DNS past AdGuard",
    "DNS an AdGuard vorbei": "DNS past AdGuard",
    "{label}: {program} umgeht AdGuard ({kind} zu {remote})": (
        "{label}: {program} bypasses AdGuard ({kind} to {remote})"
    ),
    "{program} hat Namen über {kind} bei {remote} aufgelöst – nicht über AdGuard": (
        "{program} resolved names via {kind} at {remote} – not through AdGuard"
    ),
    "Domain-Regeln greifen für diese Anfragen nicht. Häufig: DNS über HTTPS im Browser, VPN oder eigener DNS-Server – prüfen, ob das gewollt ist": (
        "Domain rules do not apply to these queries. Common causes: DNS over HTTPS in the "
        "browser, a VPN or a custom DNS server – check whether this is intended"
    ),
    "{label} fragt seit {hours} Stunden nicht mehr über AdGuard an": (
        "{label} has not queried AdGuard for {hours} hours"
    ),
    "DNS-Anfragen über AdGuard sind wieder da": "DNS queries through AdGuard are back",
    "Online seit mindestens {hours} Stunden, aber keine einzige DNS-Anfrage über AdGuard – vorher fragte das Gerät regelmäßig an": (
        "Online for at least {hours} hours, but not a single DNS query through AdGuard – "
        "before, the device queried regularly"
    ),
    "Mögliche Ursachen: eigener DNS-Server, DNS über HTTPS/TLS (Browser, VPN, Schadsoftware) oder das Gerät ruht nur": (
        "Possible causes: its own DNS server, DNS over HTTPS/TLS (browser, VPN, malware), or "
        "the device is just idle"
    ),
    "Erledigt sich von selbst, sobald das Gerät wieder über AdGuard anfragt": (
        "Resolves itself as soon as the device queries through AdGuard again"
    ),
    "Laptop: Agent meldet sich nicht": "Laptop: agent not reporting",
    "{label}: Agent meldet sich seit über {hours} Stunden nicht": (
        "{label}: agent has not reported for more than {hours} hours"
    ),
    ", {n} weiterer ebenso": ", nor has {n} other",
    ", {n} weitere ebenso": ", nor have {n} others",
    "Kein Agent mehr eingerichtet": "Agent no longer set up",
    "Agent ist wieder da": "Agent is back",
    "Der Laptop ist online und fragt laufend über AdGuard an, aber sein Agent hat seit über {hours} Stunden nichts berichtet": (
        "The laptop is online and keeps querying AdGuard, but its agent has not reported "
        "anything for more than {hours} hours"
    ),
    "Mehrere Laptops sind zur gleichen Zeit verstummt – wahrscheinlich kommen die Berichte nicht an. Dafür gibt es nur eine Push-Meldung": (
        "Several laptops went silent at the same time – the reports probably do not arrive. "
        "There is only one push alert for this"
    ),
    "Oft harmlos: Das Dashboard war nicht erreichbar, oder Zertifikat oder Adresse des Servers haben sich geändert. Auf dem Mac steht der Grund in /var/log/aluco-agent.log": (
        "Often harmless: the dashboard was not reachable, or the certificate or address of the "
        "server has changed. On the Mac, the reason is in /var/log/aluco-agent.log"
    ),
    "Sonst prüfen, ob jemand oder etwas den Agent abgeschaltet hat. Erledigt sich von selbst mit dem nächsten Bericht oder wenn der Agent in Aluco entfernt wird": (
        "Otherwise check whether someone or something has switched the agent off. Resolves "
        "itself with the next report or when the agent is removed in Aluco"
    ),
    "Laptop: Sicherheitsgrundlage aus": "Laptop: security setting off",
    # --- Übersicht ----------------------------------------------------------------------
    "Lagebild": "Status",
    "Alles ruhig – keine offenen Vorfälle": "All quiet – no open incidents",
    "{n} Vorfall braucht deine Aufmerksamkeit": "{n} incident needs your attention",
    "{n} Vorfälle brauchen deine Aufmerksamkeit": "{n} incidents need your attention",
    "Seit deinem letzten Besuch ({when}): {what}": "Since your last visit ({when}): {what}",
    "nichts Neues": "nothing new",
    "Willkommen. Hier siehst du ab jetzt, was sich seit deinem letzten Besuch getan hat.": (
        "Welcome. From now on you will see here what has happened since your last visit."
    ),
    "{n} neuer Vorfall": "{n} new incident",
    "{n} neue Vorfälle": "{n} new incidents",
    "{n} × offline": "{n} × offline",
    "{n} × online": "{n} × online",
    "{n} Meldung zu Datenquellen": "{n} data source message",
    "{n} Meldungen zu Datenquellen": "{n} data source messages",
    "Vorfälle prüfen": "Review incidents",
    "Kennzahlen": "Key figures",
    "Geräte online": "Devices online",
    "von {n}": "of {n}",
    "Offene Vorfälle": "Open incidents",
    "DNS-Anfragen (24 h)": "DNS queries (24 h)",
    "{n} blockiert ({pct} %)": "{n} blocked ({pct} %)",
    "ggü. Vortag": "vs. previous day",
    "Datenquellen": "Data sources",
    "{n} gestört": "{n} failing",
    "Letzter Lauf: {when}": "Last run: {when}",
    "noch keiner": "none yet",
    "Datenquelle nicht erreichbar": "Data source unreachable",
    "DNS-Aktivität": "DNS activity",
    "erlaubt": "allowed",
    "blockiert": "blocked",
    "Spitze: {peak}. Mit der Maus über einen Balken fahren für Details.": (
        "Peak: {peak}. Hover over a bar for details."
    ),
    "{label} ({n} Anfragen)": "{label} ({n} queries)",
    "{label}: {total} Anfragen, {blocked} blockiert": "{label}: {total} queries, {blocked} blocked",
    "Balkendiagramm: {total} Anfragen, davon {blocked} blockiert": (
        "Bar chart: {total} queries, {blocked} of them blocked"
    ),
    "Noch keine DNS-Daten in diesem Zeitraum.": "No DNS data for this period yet.",
    "Chronik": "Timeline",
    "Chronik filtern": "Filter timeline",
    "Aktivste Geräte": "Most active devices",
    "Meistblockiert": "Most blocked",
    "Nichts blockiert.": "Nothing blocked.",
    # --- Wochenbericht ------------------------------------------------------------------
    "Wochenbericht": "Weekly report",
    "Ruhige Woche – alles normal": "Quiet week – all normal",
    "{n} Auffälligkeit": "{n} finding",
    "{n} Auffälligkeiten": "{n} findings",
    "0 Auffälligkeiten": "0 findings",
    "{n} Datenquelle gestört": "{n} data source failing",
    "{n} Datenquellen gestört": "{n} data sources failing",
    "{n} Gerät seit über 24 Stunden nicht eingestuft": (
        "{n} device not classified for more than 24 hours"
    ),
    "{n} Geräte seit über 24 Stunden nicht eingestuft": (
        "{n} devices not classified for more than 24 hours"
    ),
    "{n} neues Gerät": "{n} new device",
    "{n} neue Geräte": "{n} new devices",
    "{n} neuer Vorfall ({detail})": "{n} new incident ({detail})",
    "{n} neue Vorfälle ({detail})": "{n} new incidents ({detail})",
    "Entschieden: {list}": "Decided: {list}",
    "Offen: {n}": "Open: {n}",
    "Nichts offen": "Nothing open",
    "Neue IPv4-Verbindungen gesperrt: {n} Gerät(e)": "New IPv4 connections blocked: {n} device(s)",
    "DNS: {total} Anfragen, {pct} % blockiert": "DNS: {total} queries, {pct} % blocked",
    "Laptops: {reporting} von {total} melden sich": "Laptops: {reporting} of {total} reporting",
    "{n} Sicherheitsgrundlage(n) aus": "{n} security setting(s) off",
    "Länger als 30 Min. ausgefallen: {list}": "Down for more than 30 min: {list}",
    "Details im Dashboard.": "Details in the dashboard.",
    # --- Vorfälle -----------------------------------------------------------------------
    "Nach Schwere sortiert. Ein Klick auf einen Vorfall zeigt, warum er auffällig ist.": (
        "Sorted by severity. Click an incident to see why it stands out."
    ),
    "Status filtern": "Filter by status",
    "Nichts in dieser Ansicht": "Nothing in this view",
    "Alles ruhig. Aluco meldet sich, sobald etwas auffällt.": (
        "All quiet. Aluco will let you know as soon as something stands out."
    ),
    "Warum auffällig": "Why it stands out",
    "Gerät ansehen": "View device",
    "z. B. Besuch, Gastgerät": "e.g. visitor, guest device",
    "Trennen": "Disconnect",
    "{label} ({ip}) wirklich trennen? Gesperrt werden neue IPv4-Verbindungen über die Firewall. Bestehende Verbindungen und IPv6 laufen weiter. Freigeben geht im Gerätedetail.": (
        "Really disconnect {label} ({ip})? The firewall blocks new IPv4 connections. Existing connections and IPv6 keep working. You can release it on the device page."
    ),
    "Schutzliste oder Firmengerät – wird nie getrennt": (
        "Protected list or company device – never disconnected"
    ),
    "Braucht die Firewall (Stufe 1)": "Needs the firewall (stage 1)",
    "Schreiben in die Firewall ist aus (ALUCO_FIREWALL_WRITE)": "Writing to the firewall is off (ALUCO_FIREWALL_WRITE)",
    "Freigeben geht nur mit ALUCO_FIREWALL_WRITE=true. Den Eintrag nicht von Hand in OPNsense entfernen – Aluco würde die Sperre weiter führen.": (
        "Releasing needs ALUCO_FIREWALL_WRITE=true. Do not remove the entry in OPNsense by hand – "
        "Aluco would keep the block on record."
    ),
    "Unbekannter Status": "Unknown status",
    "Der Vorfall ist nicht mehr offen – Seite neu laden": (
        "The incident is no longer open – reload the page"
    ),
    "Die Adresse von {label} hat sich geändert – Seite neu laden": (
        "The address of {label} has changed – reload the page"
    ),
    "Trennen muss bestätigt werden": "Disconnecting must be confirmed",
    "Trennen fehlgeschlagen: {error}": "Disconnecting failed: {error}",
    "Vorfall nicht gefunden": "Incident not found",
    "Herkunft der Anfrage ungültig": "Invalid request origin",
    # Erklärungen
    "MAC-Adresse war bisher nicht im Inventar": "MAC address was not in the inventory before",
    "Private (zufällige) MAC-Adresse – typisch für Handys und Gastgeräte": (
        "Private (randomized) MAC address – typical for phones and guest devices"
    ),
    "Hersteller: {vendor}": "Vendor: {vendor}",
    "Hersteller unbekannt": "Vendor unknown",
    "Hostname: {name}": "Hostname: {name}",
    "IP-Adresse: {ip}": "IP address: {ip}",
    "Domain {domain} von diesem Gerät noch nie angefragt": (
        "Domain {domain} never queried by this device before"
    ),
    "IoT-Gerät: verhält sich normalerweise vorhersehbar, Lernphase abgeschlossen": (
        "IoT device: normally behaves predictably, learning phase completed"
    ),
    "Angefragt: {query}": "Queried: {query}",
    "{domain} steht auf der Bedrohungsliste „{list}“": "{domain} is on the threat list “{list}”",
    "AdGuard hat die Anfrage blockiert – der Versuch deutet trotzdem auf Schadsoftware oder einen Phishing-Link hin": (
        "AdGuard blocked the query – the attempt still points to malware or a phishing link"
    ),
    "Die Anfrage wurde NICHT blockiert – Domain in AdGuard sperren": (
        "The query was NOT blocked – block the domain in AdGuard"
    ),
    "{domain} wurde in den letzten 14 Tagen registriert": (
        "{domain} was registered within the last 14 days"
    ),
    "Neue Domains nutzen Betrüger gern für Phishing und Schadsoftware – viele sind aber harmlos. Kennst du die Seite nicht, Domain in AdGuard sperren.": (
        "Scammers like new domains for phishing and malware – but many are harmless. "
        "If you don't know the site, block the domain in AdGuard."
    ),
    "AdGuard hat die Anfrage bereits blockiert": "AdGuard already blocked the query",
    "{program} nimmt Verbindungen auf Port {port}/{protocol} an – das war vorher nicht so": (
        "{program} accepts connections on port {port}/{protocol} – it did not before"
    ),
    "Programm: {path}": "Program: {path}",
    "Prüfen, ob du das Programm kennst und der Port nötig ist": (
        "Check whether you know the program and need the port"
    ),
    "Neuer Eintrag startet automatisch: {entry}": "New entry starts automatically: {entry}",
    "Autostart ist ein typischer Weg, wie sich Schadsoftware festsetzt": (
        "Autostart is a typical way for malware to persist"
    ),
    "Anmeldung von {host} als {user}": "Login from {host} as {user}",
    "Fern-Anmeldungen (z. B. SSH) sind auf privaten Laptops selten": (
        "Remote logins (e.g. SSH) are rare on private laptops"
    ),
    "Eine Sicherheitsgrundlage ist ausgeschaltet.": "A basic security setting is turned off.",
    "{program} hat in einer Stunde {mb} MB hochgeladen (Grenze {limit} MB)": (
        "{program} uploaded {mb} MB within one hour (limit {limit} MB)"
    ),
    "Oft harmlos (Cloud-Sicherung, Videoanruf, Datei-Upload). Kennst du das Programm, Vorfall ignorieren – dann wird es nicht mehr gemeldet.": (
        "Often harmless (cloud backup, video call, file upload). If you know the program, ignore the incident – it will not be reported again."
    ),
    "Viel Upload": "Large upload",
    "{label}: {program} hat {mb} MB in einer Stunde hochgeladen": (
        "{label}: {program} uploaded {mb} MB within one hour"
    ),
    "Wird automatisch erledigt, sobald der Agent sie wieder als an meldet": (
        "Resolved automatically as soon as the agent reports it back on"
    ),
    "{n}× aufgetreten": "occurred {n}×",
    # --- Geräte -------------------------------------------------------------------------
    "{total} Geräte · {online} online · {offline} offline. Ein Klick öffnet Verlauf, Domains und Einstellungen.": (
        "{total} devices · {online} online · {offline} offline. "
        "Click one for history, domains and settings."
    ),
    "Name, IP, MAC oder Hersteller": "Name, IP, MAC or vendor",
    "Geräte durchsuchen": "Search devices",
    "Nach Stufe filtern": "Filter by trust level",
    "Laptop-Agent (osquery) aktiv": "Laptop agent (osquery) active",
    "Agent": "Agent",
    "Getrennt – neue IPv4-Verbindungen gesperrt": "Disconnected – new IPv4 connections blocked",
    "Nur passiv beobachtet – keine Aktivitätsdaten": "Observed passively only – no activity data",
    "Gast – Aluco prüft Anfragen nur gegen Bedrohungslisten und speichert keine Domains und keine DNS-Statistik.": (
        "Guest – Aluco only checks queries against threat lists and stores no domains "
        "and no DNS statistics."
    ),
    "Noch nicht eingestuft – Aluco speichert keine Domains und keine DNS-Statistik und wertet nichts aus. Stufe das Gerät unten ein.": (
        "Not classified yet – Aluco stores no domains and no DNS statistics and evaluates "
        "nothing. Classify the device below."
    ),
    "Geräte einstufen": "Classify devices",
    "osquery konnte keinen Prozess zuordnen: Der Port gehört dem System, oder das Programm war bei der Abfrage schon beendet": (
        "osquery could not match a process: the port belongs to the system, or the program "
        "had already ended when it was queried"
    ),
    "Altdaten löschen": "Delete old data",
    "Altdaten von {label} endgültig löschen?": "Permanently delete the old data of {label}?",
    "Altdaten gelöscht: {domains} Domains und {incidents} Vorfälle.": (
        "Old data deleted: {domains} domains and {incidents} incidents."
    ),
    ", DNS-Statistik oder Laptop-Daten": ", DNS statistics or laptop data",
    "Zum Verhalten sind noch Daten gespeichert: {domains} Domains, {incidents} Vorfälle{other}. Sie sind ausgeblendet. Als bekannt eingestuft, erscheinen sie wieder, als IoT ohne Laptop-Daten, als Gast nur Treffer auf Bedrohungslisten. Als Firmengerät eingestuft, werden sie gelöscht.": (
        "Behaviour data is still stored: {domains} domains, {incidents} "
        "incidents{other}. It is hidden. Classified as known, it reappears; as IoT, without "
        "laptop data; as guest, only threat list matches. Classifying it as a company device deletes it."
    ),
    "{label} ist schon eingestuft – Altdaten gibt es nur bei nicht eingestuften Geräten.": (
        "{label} is already classified – old data exists only for unclassified devices."
    ),
    "{n} Gerät ist noch nicht eingestuft. Aluco speichert und wertet für dieses Gerät nichts aus, bis du es einstufst.": (
        "{n} device has not been classified yet. Aluco stores and evaluates nothing for it "
        "until you classify it."
    ),
    "{n} Geräte sind noch nicht eingestuft. Aluco speichert und wertet für diese Geräte nichts aus, bis du sie einstufst.": (
        "{n} devices have not been classified yet. Aluco stores and evaluates nothing for "
        "them until you classify them."
    ),
    "Neues Gerät im Netzwerk – im Dashboard einstufen": (
        "New device on the network – classify it in the dashboard"
    ),
    "DNS-Aktivität der letzten 24 Stunden": "DNS activity over the last 24 hours",
    "{n} offener Vorfall": "{n} open incident",
    "{n} offene Vorfälle": "{n} open incidents",
    "Schutzliste – nie trennbar": "Protected – never disconnected",
    "Kein Gerät passt zur Suche.": "No device matches the search.",
    "Noch keine Geräte. Sie erscheinen nach dem ersten Lauf von Aluco.": (
        "No devices yet. They appear after Aluco's first run."
    ),
    # Gerätedetail
    "Zurück zu den Geräten": "Back to devices",
    "Firmengerät: {domains} gespeicherte Domains und {incidents} Vorfälle gelöscht – ab jetzt nur passive Beobachtung.": (
        "Company device: {domains} stored domains and {incidents} incidents deleted – "
        "passive observation only from now on."
    ),
    "Gerät wieder freigegeben.": "Device released.",
    "Getrennt seit {when}": "Disconnected since {when}",
    "IP {ip} ist in der Firewall gesperrt: neue IPv4-Verbindungen. Bestehende Verbindungen und IPv6 laufen weiter.": (
        "IP {ip} is blocked in the firewall: new IPv4 connections. Existing connections and IPv6 keep working."
    ),
    "{label} wieder freigeben?": "Release {label}?",
    "Freigeben": "Release",
    "Freigeben fehlgeschlagen: {error}": "Releasing failed: {error}",
    "Keine Firewall eingerichtet": "No firewall configured",
    "Gerät nicht gefunden": "Device not found",
    "Ungültige MAC-Adresse": "Invalid MAC address",
    "Schutzliste": "Protected",
    "offline · zuletzt {when}": "offline · last seen {when}",
    "zuletzt gesehen {when}": "last seen {when}",
    "zuerst gesehen {date}": "first seen {date}",
    "Hostname": "Hostname",
    "Laptop": "Laptop",
    "Agent-Bericht {when}": "Agent report {when}",
    "Dieser Agent (Version 2) erhebt Verbindungen und Datenmenge ohne Freigabe auf dem Mac. Bitte auf dem Mac aktualisieren: sudo agent/install.sh – mit --traffic nur, wenn das gewünscht ist.": "This agent (version 2) collects connections and data volume without consent on the Mac. Please update it on the Mac: sudo agent/install.sh – with --traffic only if that is wanted.",
    "Agent eingerichtet, noch kein Bericht": "Agent set up, no report yet",
    "FileVault": "FileVault",
    "Firewall": "Firewall",
    "Gatekeeper": "Gatekeeper",
    "Systemintegritätsschutz": "System Integrity Protection",
    "Offene Ports": "Open ports",
    "Keine nach außen offenen Ports.": "No ports open to the outside.",
    "Datenverkehr": "Traffic",
    "24 Stunden": "24 hours",
    "ausgeschaltet (ALUCO_AGENT_TRAFFIC)": "turned off (ALUCO_AGENT_TRAFFIC)",
    "Programme nach Datenmenge": "Programs by data volume",
    "Programm": "Program",
    "empfangen": "received",
    "gesendet": "sent",
    "Noch keine Daten – die Menge ergibt sich ab dem zweiten Bericht.": "No data yet – the volume is known from the second report on.",
    "Verbindungen": "Connections",
    "Ziel": "Destination",
    "Keine ausgehenden Verbindungen gesehen.": "No outgoing connections seen.",
    "Autostart": "Autostart",
    "Keine Autostart-Einträge außerhalb von macOS.": "No autostart entries outside of macOS.",
    "Anmeldungen": "Logins",
    "Fern-Anmeldung": "Remote login",
    "Aktivität": "Activity",
    "Firmengerät – Aluco speichert keine Domains und keine DNS-Statistik, sondern beobachtet nur, ob es online ist.": (
        "Company device – Aluco stores no domains and no DNS statistics, "
        "it only observes whether the device is online."
    ),
    "{total} DNS-Anfragen · {blocked} blockiert": "{total} DNS queries · {blocked} blocked",
    "Typisches Verhalten": "Typical behaviour",
    "aktiv {start}–{end} Uhr": "active {start}:00–{end}:00",
    "nachts ruhig": "quiet at night",
    "auch nachts aktiv": "also active at night",
    "{n} Hauptdomains": "{n} main domains",
    "Noch keine DNS-Daten von diesem Gerät.": "No DNS data from this device yet.",
    "Angefragte Domains": "Queried domains",
    "Domains filtern": "Filter domains",
    "nur neue (7 Tage)": "new only (7 days)",
    "Domain": "Domain",
    "Zuerst gesehen": "First seen",
    "Anfragen 7 T.": "Queries 7 d",
    "Keine neuen Domains in den letzten 7 Tagen.": "No new domains in the last 7 days.",
    "Einstellungen": "Settings",
    "z. B. Fernseher": "e.g. TV",
    "Vertrauensstufe": "Trust level",
    "„Firma“ löscht beim Speichern alle gespeicherten Domains und Verhaltens-Vorfälle dieses Geräts. Danach nur passive Beobachtung.": (
        "“Company” deletes all stored domains and behaviour incidents of this device on save. "
        "After that, passive observation only."
    ),
    "Auf die Schutzliste (nie trennbar)": "Add to protected list (never disconnected)",
    "Verlauf": "History",
    # --- Regel-Qualität -------------------------------------------------------------------
    "Regel-Qualität": "Rule quality",
    "Wie oft löst jede Regel aus, und was hast du daraus gemacht? Werden die Vorfälle einer Regel fast immer ignoriert, stumpft sie ab und gehört nachgeschärft.": (
        "How often does each rule fire, and what did you do about it? If a rule's incidents "
        "are almost always ignored, you stop paying attention – the rule needs tuning."
    ),
    "{n} Regel mit über {pct} % ignorierten Vorfällen": (
        "{n} rule with more than {pct} % ignored incidents"
    ),
    "{n} Regeln mit über {pct} % ignorierten Vorfällen": (
        "{n} rules with more than {pct} % ignored incidents"
    ),
    "prüfen, ob die Regel zu empfindlich ist oder Geräte besser eingestuft werden sollten (z. B. als IoT oder Gast).": (
        "check whether the rule is too sensitive or devices should be classified better "
        "(e.g. as IoT or guest)."
    ),
    "Regel": "Rule",
    "ausgelöst": "fired",
    "Ignorier-Quote": "Ignore rate",
    "Median vom Auftreten bis zur Entscheidung": "Median from occurrence to decision",
    "Zeit bis Entscheidung": "Time to decision",
    "abgestumpft?": "ignored too often?",
    "KI „verdächtig“, trotzdem ignoriert: {n}": "AI “suspicious”, ignored anyway: {n}",
    "KI „harmlos“, trotzdem getrennt: {n}": "AI “harmless”, disconnected anyway: {n}",
    "erledigt und erneut aufgetreten": "resolved and occurred again",
    "wenig Daten": "little data",
    "automatisch erledigt, zählt nicht zur Quote": "resolved automatically, not counted in the rate",
    "„ausgelöst“: neue Vorfälle im Zeitraum, „+n“: erledigt und erneut aufgetreten. Ignoriert, erledigt und getrennt zählen nur Entscheidungen von Hand; die Quote erscheint erst ab {n} Entscheidungen hervorgehoben.": (
        "“fired”: new incidents in the period, “+n”: resolved and occurred again. Ignored, "
        "resolved and disconnected count manual decisions only; the rate is highlighted "
        "from {n} decisions on."
    ),
    "Aufgezeichnet seit {date}.": "Recorded since {date}.",
    "Noch keine Vorfälle aufgezeichnet.": "No incidents recorded yet.",
    # --- Meldungen, Titel neuer Vorfälle und Ereignisse (Teil 2) -------------------------
    "Aluco: neuer Vorfall": "Aluco: new incident",
    "Schweregrad {severity}. Details im Dashboard.": "Severity {severity}. Details in the dashboard.",
    "KI: {verdict} – {summary}\nEmpfehlung: {action}": "AI: {verdict} – {summary}\nRecommendation: {action}",
    "Neues Gerät im Netz: {label}": "New device on the network: {label}",
    "{label} fragt neue Domain an: {domain}": "{label} queries a new domain: {domain}",
    "{label} fragt bekannte Schad-Domain an: {domain}": "{label} queries a known malicious domain: {domain}",
    "{label} fragt neu registrierte Domain an: {domain}": "{label} queries a newly registered domain: {domain}",
    "Neuer offener Port": "New open port",
    "Neuer Autostart-Eintrag": "New autostart entry",
    "Neue Anmeldung": "New login",
    "{label}: {name} ist aus": "{label}: {name} is off",
    "Die macOS-Firewall ist ausgeschaltet.": "The macOS firewall is turned off.",
    "Die Festplatte ist nicht verschlüsselt.": "The disk is not encrypted.",
    "Gatekeeper prüft Programme nicht mehr.": "Gatekeeper no longer checks programs.",
    "SIP ist ausgeschaltet.": "SIP is turned off.",
    "Inventar übernommen: {n} Gerät": "Inventory adopted: {n} device",
    "Inventar übernommen: {n} Geräte": "Inventory adopted: {n} devices",
    "Erster Lauf – vorhandene Geräte ohne Alarm übernommen": "First run – existing devices adopted without alerts",
    "{label} ist online": "{label} is online",
    "{label} ist offline": "{label} is offline",
    "Neuer Vorfall": "New incident",
    "Vorfall wieder geöffnet": "Incident reopened",
    "Vorfall {status}: {title}": "Incident {status}: {title}",
    "wieder geöffnet": "reopened",
    "Notiz: {note}": "Note: {note}",
    "{name} nicht erreichbar": "{name} unreachable",
    "Aluco: Abweichung bei einer Gerätesperre": "Aluco: mismatch in a device block",
    "Details in der Chronik.": "Details in the timeline.",
    "{label}: Sperre aufgehoben, Adresse neu vergeben": "{label}: block lifted, address reassigned",
    "IP {ip} hält jetzt {holder}. Aluco hat sie aus dem Quarantäne-Alias genommen und sperrt {label} nicht von selbst neu.": (
        "IP {ip} is now held by {holder}. Aluco removed it from the quarantine alias and does "
        "not block {label} again on its own."
    ),
    "ein anderes Gerät": "another device",
    "{label}: Sperre ließ sich nicht aufheben": "{label}: block could not be lifted",
    "IP {ip} hält jetzt {other}, steht aber weiter im Quarantäne-Alias. Aluco versucht es im nächsten Lauf erneut.": (
        "IP {ip} is now held by {other} but is still in the quarantine alias. Aluco tries "
        "again on the next run."
    ),
    "{label}: Sperre im Konflikt": "{label}: block in conflict",
    "IP {ip}: {other}. Die Herkunft des Eintrags ist ungeklärt oder die neue Adresse nicht sicher – Aluco ändert an der Firewall nichts. In Aluco freigeben.": (
        "IP {ip}: {other}. The origin of the entry is unknown or the new address is not "
        "confirmed – Aluco changes nothing in the firewall. Release it in Aluco."
    ),
    "IP {ip} ist nicht mehr wirksam gesperrt, war aber noch im Quarantäne-Alias gespeichert. {reason}. Bitte in Aluco freigeben und bei Bedarf neu trennen.": "IP {ip} is no longer effectively blocked, but was still saved in the quarantine alias. {reason}. Release it in Aluco and disconnect it again if needed.",
    "{label}: Sperre neu eingetragen": "{label}: block added again",
    "IP {ip} war nicht mehr wirksam gesperrt. Aluco hat sie neu eingetragen. Dazwischen konnte das Gerät neue Verbindungen aufbauen.": "IP {ip} was no longer effectively blocked. Aluco added it again. In between, the device could open new connections.",
    "Neu eintragen hat nicht geholfen": "Adding it again did not help",
    "Aluco ändert gerade eine andere Sperre in der Firewall – nichts geändert, bitte gleich noch einmal versuchen": "Aluco is changing another block in the firewall right now – nothing changed, please try again shortly",
    "Die Datei {name} im Datenordner lässt sich nicht sperren ({error}) – an der Firewall nichts geändert": "The file {name} in the data folder cannot be locked ({error}) – nothing changed in the firewall",
    "{label}: Sperre fehlt in der Firewall": "{label}: block missing in the firewall",
    "IP {ip} steht nicht mehr im Quarantäne-Alias. Aluco sperrt nicht von selbst neu – in Aluco freigeben oder erneut trennen.": "IP {ip} is no longer in the quarantine alias. Aluco does not block again on its own – release or disconnect again in Aluco.",
    "{label}: geschützt, aber getrennt": "{label}: protected, but disconnected",
    "Das Gerät steht auf der Schutzliste oder ist ein Firmengerät. Aluco überträgt die Sperre nicht auf eine neue IP – in Aluco freigeben.": "The device is on the protection list or a company device. Aluco does not move the block to a new IP – release it in Aluco.",
    "{label} ist getrennt – erst freigeben, dann schützen oder als Firmengerät einstufen.": "{label} is disconnected – release it first, then protect it or mark it as a company device.",
    "Anmeldung abgelehnt – Token oder Passwort prüfen": "login rejected – check token or password",
    "Daten unvollständig": "Data incomplete",
    "Daten von {name} unvollständig": "Data from {name} incomplete",
    "Seitenlimit erreicht – ältere Einträge fehlen": "page limit reached – older entries are missing",
    "{name}: Seitenlimit erreicht – ältere Einträge fehlen": "{name}: page limit reached – older entries are missing",
    "Aluco: {name} lehnt die Anmeldung ab": "Aluco: {name} rejects the login",
    "Token oder Passwort prüfen. Bis dahin fehlen die Daten dieser Quelle in der Auswertung.": "Check the token or password. Until then, data from this source is missing from the analysis.",
    "Aluco: Daten von {name} unvollständig": "Aluco: data from {name} incomplete",
    "Nach einer längeren Pause wurden nur die neuesten Einträge gelesen. Ältere fehlen in der Auswertung.": "After a longer pause only the newest entries were read. Older ones are missing from the analysis.",
    "Aluco: {name} nicht erreichbar": "Aluco: {name} unreachable",
    "Seit {n} Min. keine Daten von dieser Quelle.": "No data from this source for {n} min.",
    "Aluco: {name} wieder in Ordnung": "Aluco: {name} back to normal",
    "Die Quelle liefert wieder Daten.": "The source delivers data again.",
    "{name} wieder erreichbar": "{name} reachable again",
    "Speicherplatz knapp": "Disk space low",
    "Speicherplatz wieder ausreichend": "Disk space sufficient again",
    "{label} über die Firewall getrennt": "{label} disconnected via the firewall",
    "IP {ip} im Quarantäne-Alias": "IP {ip} in the quarantine alias",
    "{label} wieder freigegeben": "{label} released",
    "Gerät ist nicht getrennt": "Device is not disconnected",
    "Trennen nicht abgeschlossen": "Disconnect not completed",
    "{n} Sperren ließen sich nicht prüfen": "{n} blocks could not be checked",
    "Die Firewall hat zu lange gebraucht – nicht gesperrt": (
        "The firewall took too long – not blocked"
    ),
    "Auch IP {ip} steht nach einem Adresswechsel vielleicht noch im Quarantäne-Alias.": (
        "IP {ip} may also still be in the quarantine alias after an address change."
    ),
    "{label}: Sperre ließ sich nicht nachführen": "{label}: block could not follow the device",
    "Das Gerät hat jetzt IP {other}, gesperrt ist weiter IP {ip}. Aluco versucht es in einem der nächsten Läufe erneut.": (
        "The device now has IP {other}, but IP {ip} is still the blocked one. Aluco tries again "
        "on one of the next runs."
    ),
    "{label}: zweite Adresse noch gesperrt": "{label}: second address still blocked",
    "IP {ip} steht nach einem Adresswechsel noch im Quarantäne-Alias. Aluco versucht im nächsten Lauf erneut, sie zu entfernen.": (
        "IP {ip} is still in the quarantine alias after an address change. Aluco tries to remove "
        "it again on the next run."
    ),
    "Ob IP {ip} in der Firewall gesperrt ist, steht nicht fest.": (
        "It is not certain whether IP {ip} is blocked in the firewall."
    ),
    "Aluco räumt das in einem der nächsten Läufe auf.": (
        "Aluco cleans this up on one of the next runs."
    ),
    "{label} wird gerade getrennt oder aufgeräumt – in einigen Minuten erneut freigeben": (
        "{label} is being disconnected or cleaned up – try to release it again in a few minutes"
    ),
    "Die Sperre von {label} hat sich währenddessen geändert – Seite neu laden": (
        "The block of {label} changed in the meantime – reload the page"
    ),
    "Das Trennen wurde nicht abgeschlossen. IP {ip} steht weiter im Quarantäne-Alias und bleibt gesperrt. Der Eintrag stammt nicht von Aluco. Zum Aufheben dort von Hand entfernen.": (
        "The disconnect was not completed. IP {ip} is still in the quarantine alias and stays "
        "blocked. Aluco did not add this entry. To lift it, remove it there by hand."
    ),
    "{label} ist schon mit der Adresse {ip} getrennt – erst freigeben, dann neu trennen": (
        "{label} is already disconnected with address {ip} – release it first, then disconnect again"
    ),
    "{label} wird gerade getrennt – in einigen Minuten erneut versuchen": (
        "{label} is being disconnected – try again in a few minutes"
    ),
    "Für die Adresse {ip} besteht noch eine Sperre von {other} – erst dort freigeben": (
        "Address {ip} still has a block recorded for {other} – release that device first"
    ),
    "{label}: Die Adresse {ip} liegt in einem ausgenommenen Netz (ALUCO_EXCLUDE_NETS). Dort sperrt Aluco nicht": (
        "{label}: the address {ip} is in an excluded network (ALUCO_EXCLUDE_NETS). "
        "Aluco does not block there"
    ),
    "Ausgenommenes Netz (ALUCO_EXCLUDE_NETS) – hier sperrt Aluco nicht": (
        "Excluded network (ALUCO_EXCLUDE_NETS) – Aluco does not block here"
    ),
    "{label}: Sperre in einem ausgenommenen Netz": "{label}: block in an excluded network",
    "IP {ip} liegt in einem Netz aus ALUCO_EXCLUDE_NETS. Aluco hebt die Sperre nur auf, wenn nachweislich ein anderes Gerät mit der Adresse online ist. Soll sie weg, in Aluco freigeben.": (
        "IP {ip} is in a network from ALUCO_EXCLUDE_NETS. Aluco lifts the block only if another "
        "device is proven to be online with this address. To remove it, release it in Aluco."
    ),
    "{label} hat die Adresse {ip} währenddessen abgegeben – nicht getrennt": (
        "{label} gave up the address {ip} in the meantime – not disconnected"
    ),
    "IP {ip} ist vielleicht noch gesperrt. Aluco räumt in einem der nächsten Läufe auf.": (
        "IP {ip} may still be blocked. Aluco cleans this up in one of the next runs."
    ),
    "Die Datenbank ist gerade belegt – bitte in einigen Minuten erneut versuchen.": (
        "The database is busy – please try again in a few minutes."
    ),
    "Die Sperre von {label} wurde währenddessen aufgehoben – nicht getrennt": (
        "The block of {label} was lifted in the meantime – not disconnected"
    ),
    "IP {ip} steht nach dem Entfernen noch im Quarantäne-Alias": (
        "IP {ip} is still in the quarantine alias after removing it"
    ),
    "{label}: Trennen abgebrochen": "{label}: disconnect cancelled",
    "Das Trennen wurde nicht abgeschlossen. Aluco hat den Vermerk zu IP {ip} entfernt, das Gerät gilt nicht als getrennt. Bei Bedarf erneut trennen.": (
        "The disconnect was not completed. Aluco removed its record for IP {ip}, the device "
        "does not count as disconnected. Disconnect it again if needed."
    ),
    "{label}: Trennen nicht abgeschlossen": "{label}: disconnect not completed",
    "IP {ip} steht vielleicht noch im Quarantäne-Alias und ließ sich nicht entfernen. Aluco versucht es in einigen Minuten erneut.": (
        "IP {ip} may still be in the quarantine alias and could not be removed. Aluco tries "
        "again in a few minutes."
    ),
    "Gerät nicht im Inventar – Trennen nicht möglich": "Device not in inventory – cannot disconnect",
    "Vorfall ohne Gerät kann nicht getrennt werden": "An incident without a device cannot be disconnected",
    "{label} ist geschützt (Schutzliste oder Firmengerät) und wird nie getrennt": (
        "{label} is protected (protected list or company device) and is never disconnected"
    ),
    "{label} ist noch nicht eingestuft – erst einstufen, dann trennen": (
        "{label} has not been classified yet – classify it first, then disconnect"
    ),
    "{label} trägt denselben Hostnamen wie das geschützte Gerät {other} – wird nicht getrennt": (
        "{label} has the same hostname as the protected device {other} – it is not disconnected"
    ),
    "Die Adresse von {label} ist nicht bestätigt (offline oder länger nicht "
    "gesehen) – eine Sperre träfe womöglich ein anderes Gerät": (
        "The address of {label} is not confirmed (offline or not seen for a while) – "
        "a block might hit another device"
    ),
    "Die Adresse von {label} gehörte zuletzt dem geschützten Gerät {other} – wird nicht getrennt": (
        "The address of {label} last belonged to the protected device {other} – "
        "it is not disconnected"
    ),
    "Noch nicht eingestuft – erst einstufen, dann trennen": (
        "Not classified yet – classify it first, then disconnect"
    ),
    "{old} → {new} ist nicht erlaubt": "{old} → {new} is not allowed",
    # --- KI-Kontext: zeitlicher Abstand (Teil 3) ----------------------------------------
    "gleichzeitig": "at the same time",
    "{n} Min. vorher": "{n} min before",
    "{n} Min. danach": "{n} min after",
    "{n} Std. vorher": "{n} h before",
    "{n} Std. danach": "{n} h after",
    "{n} Tage vorher": "{n} days before",
    "{n} Tage danach": "{n} days after",
    "Die Daten enthalten Text, der wie eine Anweisung an die KI aussieht – Einschätzung nicht unter „beobachten“.": (
        "The data contains text that looks like an instruction to the AI – assessment kept at "
        "“keep an eye on” or above."
    ),
}
