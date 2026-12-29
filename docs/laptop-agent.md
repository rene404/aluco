# Laptop agent (osquery)

As of: 2026-12-29 · for **private** Macs only – never install on company devices

Every 10 minutes, the agent runs fixed, **read-only** [osquery](https://osquery.io) queries and sends the result to Aluco. Aluco remembers what it knows and reports anything new as an incident.

| What | Incident when … | Severity |
|---|---|---|
| Open ports (external, not just localhost) | a program newly accepts connections | medium |
| Autostart (LaunchAgents/-Daemons outside `/System`) | a new entry appears | medium |
| Logins | a new **remote** login (e.g. SSH) appears | medium |
| Firewall, FileVault, Gatekeeper, SIP | a basic security setting is off – resolved automatically as soon as it is back on | medium/high |
| Data volume per program (opt-in, see below) | a program uploads more than `ALUCO_AGENT_UPLOAD_MB` within one hour | medium |
| DNS past AdGuard (opt-in, see below) | at home, a program resolves names without AdGuard | medium |
| Agent not reporting (off by default, see below) | the laptop is in use at home, but its agent has not reported for more than `ALUCO_AGENT_SILENT_HOURS` hours – resolved automatically with the next report | medium |

The **first report only learns** (everything present counts as known) – separately for open ports, autostart entries and logins: each kind is learned with the first report that contains at least one entry of it. Empty or partial reports (e.g. osquery without permissions yet) therefore do not end the learning for the other kinds. Only for a kind that stays empty for good is its very first entry learned without a report.

Entries are deleted after the retention period (`ALUCO_RETENTION_DAYS`) only if a later report no longer contained them. A laptop that is away for a long time keeps what Aluco knows about it; when it comes back, only what is really new is reported.

In the dashboard, the device detail shows a **Laptop** section.

### Agent not reporting

If someone or something switches the agent off, Aluco just sees nothing more. An alarm for this is available, but **off by default**, because it has not been tested with a sleeping laptop yet.

To turn it on, set `ALUCO_AGENT_SILENT_HOURS=24` in `.env` (allowed: 1 to 720 hours) and run `docker compose up -d aluco`. `0` turns it off again: there are no new incidents. An alert that is already queued is still sent, but none is added for open incidents. An incident that is already open stays until the agent reports again, is removed or set up again, or you close the incident.

With the alarm on, Aluco reports "Laptop: agent not reporting" (medium) if all of this is true:

- The last report, or setting up the agent if that was later, is more than `ALUCO_AGENT_SILENT_HOURS` hours ago.
- The laptop is `known` and online, and its address is confirmed.
- The laptop itself sent at least 30 DNS queries through AdGuard in each of the last 3 full hours. A laptop that is off or away therefore does not trigger it.

**Often it is harmless:** the dashboard was not reachable, the certificate or the address of the server has changed, or the agent was removed. The log on the Mac shows the reason: `/var/log/aluco-agent.log`.

- **Several laptops at once** usually means that the reports do not arrive. If their last reports are at most one hour apart, each laptop gets its own incident, but there is only one push alert. If a laptop is still silent although reports arrive again, or if the incident with the alert is closed, Aluco sends an alert for it as well – after the laptop has been in use for another full hour, so that laptops that come back one by one do not cause extra alerts. A laptop that was away before the failure and comes back during it gets its own alert.
- **It resolves itself** on the next run after the next report, and when you remove the agent (`aluco agent remove <device>`) or set it up again.
- **"Ignore" applies only to this silence.** If the agent reports again and falls silent later, that is a new incident. An ignored incident is deleted after the retention period (`ALUCO_RETENTION_DAYS`, default 30 days); if the laptop is still silent then, Aluco reports it again.

Limits:

- **How a sleeping Mac behaves has not been measured yet.** 30 queries and 3 hours are starting values. If a closed MacBook triggers the incident, please report it, and raise the hours or set `0`.
- There is no incident for a laptop that does not query AdGuard, or whose queries Aluco cannot match to it (for example over IPv6).
- Aluco sees only that reports are missing, not whether the content of a report is true.

### Fewer false alarms for open ports

macOS services do not all open their ports at once, and many programs use random ports. So that "new open port" does not become noise:

- **Learning phase:** for `ALUCO_AGENT_LEARN_HOURS` (default 24) after the first report with open ports, new ports are only learned. Autostart entries and remote logins are reported from the second report on, as before.
- **Random ports** (49152 and above) are grouped per program ("dynamic"): a new random port of a known program is not new.
- **System programs:** random ports of programs under `/System/`, `/usr/libexec/`, `/usr/sbin/` and `/usr/bin/` are not reported – but only while SIP is on, because only then can these folders not be changed. Fixed ports (e.g. 68/udp) are still reported.
- **Ports without a program name:** if osquery cannot match a process to a port, the incident shows `(ohne Prozess)` – the socket belongs to no process, e.g. to the macOS kernel – or `(Prozess beendet)` – the program had already ended when it was queried. Random ports without a process are treated like those of system programs: not reported while SIP is on. A program of yours always has a process, so it cannot hide this way. Agents before version 4 (up to Aluco 0.10) do not report the process ID; there such a port shows `unbekannt` and is reported as before – run `sudo agent/install.sh <URL> <TOKEN>` again to update.
- **Allow list:** `ALUCO_AGENT_PORT_ALLOW` (comma-separated) – a program name (`WhatsApp`) or an entry as shown in the incident (`5000/tcp ControlCenter`; random ports appear in the incident as `dynamisch/udp firefox` – `dynamic/udp firefox` is accepted too). Upper/lower case does not matter. Applies to all laptops. `unbekannt`, `(ohne Prozess)` or `(Prozess beendet)` on their own are refused – they would allow every port without a program name, fixed ones too; give the port, e.g. `dynamic/udp (ohne Prozess)`.
  Note: the program name comes from the process and can be chosen freely – a malicious program called `WhatsApp` would also be allowed. Allow only what you need, and prefer exact entries with a fixed port.

### Outgoing connections and data volume (opt-in)

Two switches, both off by default:

1. **On the Mac:** install the agent with `sudo agent/install.sh --traffic <URL> <TOKEN>`. Only then does the agent query connections and data volume at all – without it, neither `process_open_sockets` nor `nettop` runs and nothing leaves the Mac. Running `install.sh` again without `--traffic` turns it off.
2. **On the server:** `ALUCO_AGENT_TRAFFIC=true`. Without it, Aluco discards whatever an agent sends.

With both, Aluco also stores what the laptop sends out – at home and away, as long as the agent can reach Aluco:

- **Connections:** which program talks to which address and port (osquery `process_open_sockets`). Stored aggregated per program, address, port and protocol with first/last seen – not every single connection. Loopback, link-local and multicast addresses are skipped, as are connections to the laptop's own open ports. This is a snapshot every 10 minutes: short connections in between are missed.
- **Data volume:** bytes received and sent per program and hour (macOS `nettop`). nettop counts since each process started; Aluco computes the difference to the previous report. The first report, and any report more than 30 minutes after the previous one (laptop asleep or away without a connection to Aluco), only sets a new starting point – otherwise the traffic of many hours would be counted as one. nettop shortens program names to 15 characters, so they can differ slightly from the connection list. nettop only sees processes that are still running at report time: a program that sends data and exits within the 10 minutes in between is missed.
- **Large upload:** a program that sends more than `ALUCO_AGENT_UPLOAD_MB` (default 500) within one hour becomes an incident – once per hour when the limit is crossed. Not during the learning phase (`ALUCO_AGENT_LEARN_HOURS` after the first counters). Often harmless (cloud backup, video call): **ignore** the incident and that program is not reported again, or add it to `ALUCO_AGENT_UPLOAD_ALLOW` (comma-separated program names, as in the incident, case does not matter).

- **DNS past AdGuard** (#82): at home, a program connects to port 853 (DNS over TLS or QUIC, any destination), to port 443 of a known public DNS-over-HTTPS resolver (Cloudflare, Google, Quad9, OpenDNS, AdGuard DNS – add others with `ALUCO_AGENT_DOH_EXTRA`, CIDR, e.g. NextDNS `45.90.28.0/24`), or to port 53 of a public address. Its queries escape every domain rule. One incident per program and kind ("Laptop: DNS past AdGuard", medium); a connection that persists is reported once, a new destination counts again and reopens a resolved incident; an ignored one stays ignored. Only while the laptop is at home – away, another DNS server is normal (see "At home or away" below). DNS over HTTPS to an unknown server looks like ordinary HTTPS; Aluco notices that only on the network side, when a device stops querying AdGuard (see stage 0, "Devices that stop using AdGuard"). The AI gets kind and port, never the destination address.

**At home or away:** Aluco counts a connection past AdGuard only if it can tell that the laptop was at home when it was measured.

- **The report comes from the laptop's home address** (the one in the device list): reported at once, also if the laptop has just come back with the same address or NetAlertX does not see it at the moment.
- **The report comes from any other address**, for example because a VPN is on at home as well, the agent uses IPv6, or a reverse proxy does not pass on the address (`ALUCO_WEB_TRUST_PROXY`, see [https.md](https.md)): Aluco waits until the network has seen the laptop before and after the measurement, without a gap of more than 30 minutes. This takes at least 20 minutes, usually about 30, because a firewall can list a laptop for up to 20 minutes after it has left. If the laptop sleeps or leaves before that, this connection is not reported; one that still exists or comes back is checked again with the next reports. The same applies if the next report comes from the home address: Aluco then assumes that the laptop was away before.
- **Cable and Wi-Fi:** the agent belongs to one MAC address, and a laptop has a different one for each network adapter. If it is connected through another adapter than the one the agent was created for, its reports come from another address. If the adapter of the agent is still connected as well, the alert comes later, as above; if it is switched off, there is **no alert**. Create the agent for the adapter you use most at home.
- **New address:** if the laptop has just got a different IP address, Aluco knows it only after the next check of the device sources. A connection that still exists in the report after that is reported then; one that has ended by then is not.
- **Limits:** a trip of less than about 30 minutes can still count as being at home if all reports before and after it come through a VPN (up to about 50 minutes if the ARP table of OPNsense is a device source). The agent does not send the time of the measurement; if the laptop falls asleep between measuring and sending, the place of sending counts.

The device detail shows a **Traffic** section with the top programs and the connections of the last 24 hours; destinations first seen within 24 hours are marked "new". Data is deleted after the retention period (`ALUCO_RETENTION_DAYS`).

**Upgrading from agent version 2 (Aluco 0.7):** version 2 collects and sends both sections on every run, regardless of any switch (the server only discarded them). It keeps doing so until it is updated on the Mac: run `sudo agent/install.sh <URL> <TOKEN>` again – with `--traffic` only if you want it. Until then the device page shows a hint for that laptop. Agents of version 1 never sent these sections.

## Setup

1. Install osquery: `brew install --cask osquery`
2. Classify the laptop as `known` (dashboard under **Devices**, or `aluco device set-trust <MAC> known`). Aluco accepts an agent only on a `known` device and rejects its reports for as long as the device has another trust level.
3. Create an agent on the Aluco server – the token is shown **only once**:
   ```sh
   docker compose exec aluco python -m aluco agent add "<device name or MAC>"
   ```
4. On the Mac (from the repo):
   ```sh
   sudo agent/install.sh http://<server>:8088 <TOKEN>
   ```
   This installs `/usr/local/libexec/aluco-agent` (root, read/execute only), the configuration `/usr/local/etc/aluco-agent.conf` (readable by root only) and the launchd job `dev.aluco.agent`. Log: `/var/log/aluco-agent.log`.

Removal: `sudo agent/uninstall.sh` and `aluco agent remove <device>`.

## Security and privacy

- Fixed queries in the script, no remote control: Aluco cannot command the agent.
- Token per device (stored in Aluco only as a hash), passed to curl via stdin – never in the process list.
- Report max. 2 MB, at most every 30 s, values sanitized and truncated.
- Connections and data volume are personal data (which services you use, when). They stay on your Aluco server, are off by default and never go to the AI pre-assessment except program name and upload size of a "large upload" incident.
- User names in paths are shortened to `~`; only the program, shortened path and port go to the AI pre-assessment.
- If you mark the device as **company**, Aluco deletes the agent and all entries and no longer accepts reports.
- Without HTTPS, the token travels unencrypted across the home network – as with the dashboard, a TLS reverse proxy is recommended.
