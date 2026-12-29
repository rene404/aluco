# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions follow [SemVer](https://semver.org/).

## [0.13.1] – 2026-12-29

More reliable backup and restore. Nothing changes in Aluco itself, and the database schema stays the same (v15).

- **If your data folder is a symbolic link, your existing backups contain no data.** Enter the target of the link as `ALUCO_DATA_DIR` in `.env` before you update.
- **The update to 0.13.1 itself still makes its backup with the old script.** Run `scripts/backup.sh` once after the update.
- If `ALUCO_DATA_DIR` in `.env` has quotes, `~`, `$` or a comment behind it, write it without them; otherwise backup, restore and the next update stop.
- Otherwise you do not have to do anything, unless Aluco cannot write to its database after an earlier restore (see "Fixed").

### Changed
- **`scripts/restore.sh` checks the backup before it stops the services.** It unpacks the archive next to the data folder first. If the archive is damaged, contains no Aluco database or invalid settings, or if there is not enough space, it stops there and everything keeps running. If something fails or you interrupt it later, it says where the previous data is and how to start the services again. An archive without an Aluco database is now refused. The previous `compose.override.yaml` is kept as well.
- **`scripts/backup.sh` reports success only if the Aluco database is in the archive.** Before, it did so without any data if the data folder was a symbolic link; enter the target of the link as `ALUCO_DATA_DIR` instead. If there is no database in the data folder, for example because the drive is not mounted, the script names the folder (exit code 3), and `scripts/update.sh` stops before it changes anything. If Aluco has never run, you can update without a backup: `ALUCO_UPDATE_WITHOUT_BACKUP=1 scripts/update.sh`.
- Only one backup or restore runs at a time; a second one waits. Before, two at once could produce an archive without the database.
- The backup, restore and update scripts refuse an `ALUCO_DATA_DIR` that Docker Compose reads differently than they do (quotes, `~`, `$` or a comment behind it), and stop if they cannot read `.env`. `restore.sh` does so before it stops any service.

### Fixed
- **After a restore, Aluco could not write to its database if `aluco` was not running during the backup** (stopped or restarting again and again). The dashboard worked, but every run failed. `restore.sh` now corrects the owner, also for existing archives. If you are affected now: `sudo chown 10001:10001 data/aluco/aluco.db`, then `docker compose restart aluco aluco-web`.
- **Restoring with an absolute path in `ALUCO_DATA_DIR`** unpacked the data into the wrong folder, and Aluco started without data or not at all. Existing archives are complete and can be restored now.
- **`ALUCO_DATA_DIR` with a slash at the end:** the restore stopped with all services down, and the backup contained the live database and the downloaded lists. Both now work as without the slash.
- `restore.sh` also works if the current `.env` has an invalid value.
- A backup that fails or is interrupted deletes its unfinished `.tar.gz.part` file, and Ctrl+C now stops it at once. Files from earlier versions stay; you can delete them.
- `.env.vor-restore-*` and `data.vor-restore-*` contain passwords and are now in `.gitignore`.

## [0.13.0] – 2026-12-29

For installations with the laptop agent: fewer false "DNS past AdGuard" alerts, and an optional alarm for an agent that falls silent. For everyone, the weekly report also counts unclassified devices. The database schema does not change (v15).

- **You do not have to do anything after the update.** The agent on the laptops has not changed since 0.12.1.
- **The new alarm is off.** You can turn it on, but how it behaves with a sleeping Mac has not been measured yet.
- **If you turned the alarm on and go back to 0.12.1**, also restore a backup from before you turned it on; it does not have to be from before the update (see "Going back to the previous version" in `docs/operations.md`). 0.12.1 does not know the new incidents: it shows them whatever the trust level of the device is, and they do not resolve themselves there.

### Added
- **Aluco can report when a laptop agent falls silent (off by default).** Turn it on with `ALUCO_AGENT_SILENT_HOURS=24` in `.env`. If a laptop is then in use at home but its agent has not reported for more than 24 hours, there is an incident "Laptop: agent not reporting" (medium). It resolves itself with the next report. If several laptops fall silent together, there is only one push alert; a laptop that stays silent after the others are back gets its own. It is off because the behavior of a sleeping Mac has not been measured yet; see "Agent not reporting" in `docs/laptop-agent.md`.
- **The weekly report counts unclassified devices:** how many devices seen in the last 7 days have not been classified for more than 24 hours. There is no line if there are none. The overview in the dashboard shows the same line.

### Changed
- README and `docs/architecture.md` say that Suricata is planned; Aluco does not read its data yet.
- **Incidents of a rule that this version does not know are locked.** They can only come from a newer version. Whatever the trust level, the incidents and their timeline entries are hidden in the dashboard and the MCP server, there are no push alerts and no AI assessment, and they are deleted together with the behavior data of a device. The "Rules" page and the weekly report still count them, without device or content.

### Fixed
- **No more "DNS past AdGuard" alerts right after a laptop leaves home** (only with `ALUCO_AGENT_TRAFFIC=true`). A laptop with the agent counted as at home for up to 2 hours after it had left, so another DNS server on the road became an incident. Aluco now reports a connection past AdGuard only if it can tell that the laptop was at home when it was measured. If the report comes from the laptop's home address, it is reported at once, now also right after a longer absence if the address is still the same. If it comes from another address, for example because a VPN is on at home as well or the laptop uses another network adapter than the one the agent was created for, it is reported later, usually after about 30 minutes, and not at all if the laptop sleeps or leaves before that and the connection does not come back, or if the adapter of the agent is switched off. See "At home or away" in `docs/laptop-agent.md`.
- A new DNS destination that a laptop first used away from home now reopens a resolved "DNS past AdGuard" incident when it is used at home.
- **Backup and update no longer stop while Aluco downloads the list of newly registered domains.** `scripts/backup.sh` packed this list as well and stopped with "file changed as we read it" if it changed at that moment. The list is no longer in the backup; Aluco downloads it again after a restore. The backup can still stop if a file of AdGuard Home or NetAlertX changes while it is packed. **The update to 0.13.0 itself still uses the old script:** if it stops with this message, your current version keeps running; wait a few minutes and start it again. You can delete the unfinished `.tar.gz.part` file in `backups/`.

## [0.12.1] – 2026-12-28

For installations that use Disconnect with OPNsense: a second firewall rule, and more reliable changes to the quarantine alias. The database schema does not change (v15).

- **If you use Disconnect, add the second rule in OPNsense yourself.** The update does not do this, and without the rule, new connections from the internet can still reach a disconnected device if a port forwarding or another rule allows them. The steps are under "Change an existing setup" in `docs/opnsense.md`; test the rules afterwards.
- If you did not connect OPNsense, you do not have to do anything.

### Changed
- **OPNsense guide: add a second firewall rule if you use Disconnect.** With the rule from the guide so far, new connections from the internet through a port forwarding or another permission still reach a disconnected device. The guide now has a second rule that blocks them over IPv4. See "Change an existing setup" in `docs/opnsense.md`. This is a change in OPNsense; updating Aluco does not add the rule. It is also needed to end existing connections by hand in OPNsense: without it, some of them can come back at once (see "End existing connections"). Existing connections and IPv6 are still not blocked.
- The steps in the web interface of OPNsense were tried out with OPNsense 26.7 in a virtual machine and corrected. The first rule now uses an alias for the Aluco server and also covers IPv6; this has no effect yet, because Aluco adds no IPv6 addresses.
- **Aluco adds a lost block again, once.** If an address that Aluco blocked itself is still saved in the quarantine alias but no longer effectively blocked, the next run adds it again and notes it in the timeline of the device. It does so only if the device could be disconnected right now, and reports it if that is not possible or does not help. If the address is missing from the saved alias as well, Aluco only reports it, as before. Entries that Aluco did not set are not touched. Needs `ALUCO_FIREWALL_WRITE=true`.

### Fixed
- **Changes to the firewall alias no longer overlap.** The dashboard and the runner are separate processes and could change the quarantine alias at the same moment. Afterwards, a disconnected device could be online again although its address was still saved in the alias, or a released one could stay blocked. Aluco now makes its changes one after the other, using a lock file (`firewall.lock`) in the data folder. Disconnect and Release wait up to 30 seconds for another change; if it takes longer, they say so and change nothing, and the runner tries again on its next run. This does not cover changes that somebody makes in OPNsense at the same moment, or a request that OPNsense is still working on after a timeout: check the alias after timeouts (see "Known limit" in `docs/opnsense.md`).

## [0.12.0] – 2026-12-27

Safer firewall blocks, and the Disconnect button works for the first time. `ALUCO_EXCLUDE_NETS` takes effect in the Docker installation. Stored incidents and DNS queries are used only for the right device and trust level. **Read this before you update:**

- **If you connected OPNsense, release all disconnected devices before the update** and check the alias (see "Before updating from 0.11.0 or earlier" in `docs/operations.md`). Aluco now writes to the firewall only with `ALUCO_FIREWALL_WRITE=true`.
- **Make a backup** (`scripts/update.sh` does it): the database moves from schema v13 to v15, and older versions refuse it.
- **After the update, check with `docker compose ps`** that no service keeps restarting. `scripts/update.sh` checks only the dashboard.
- **"Disconnected" does not mean completely offline.** Disconnect blocks new IPv4 connections. **Existing connections continue** until you delete the states of the device in OPNsense (*Firewall → Diagnostics → States*), and **IPv6 is not blocked**. The dashboard said "no internet" before; the texts now say what is blocked.
- **Check your firewall rule**: it must be before every rule that allows traffic from the LAN, including "Default allow LAN to any rule", otherwise a disconnected device can stay online. OPNsense evaluates floating and group rules first, so check them as well (see `docs/opnsense.md`). Disconnect and Release were tested once with a real OPNsense 26.7 in a virtual machine, not on real hardware and not with later versions. Try them with a device of your own first.

### Security
- **python-multipart 0.0.36** (from 0.0.34): fixes a denial of service (medium) that could be triggered on the login page without logging in ([CVE-2026-149228](https://github.com/Kludex/python-multipart/security/advisories/GHSA-qj86-fwff-p8c8)). Affects Aluco up to 0.11.0 if someone can reach the dashboard: it can become slow or unavailable; no data is exposed.

### Changed
- **Aluco writes to the firewall only with `ALUCO_FIREWALL_WRITE=true`.** Before, setting `OPNSENSE_URL` was enough for Aluco to add and remove entries in the quarantine alias – when you disconnect a device, and on its own on every run when it checks the blocks. Now the default is read-only: the ARP table is still used, but Disconnect and Release are disabled and the runner does not touch the alias. **If you use OPNsense to disconnect devices, add `ALUCO_FIREWALL_WRITE=true` to `.env` after the update and run `docker compose up -d aluco aluco-web`**, and test the rule in a network you are authorised to change. If the test fails, release the device and turn the setting off again (see "Test the rule" in `docs/opnsense.md`). An unknown value stops the start. **Blocks that already exist are no longer checked while writing is off**: if another device gets a blocked address, its new IPv4 connections are blocked as well and Aluco does not report it. The runner logs an error at start while such blocks exist; the dashboard says why Disconnect and Release are not available. **Release disconnected devices before the update** and check the alias (see "Before updating from 0.11.0 or earlier" in `docs/operations.md`).
- Python dependencies updated (`uvicorn` 0.58.0, `anthropic` 2.22.0).

### Fixed
- **`ALUCO_EXCLUDE_NETS` now works in the Docker installation.** `compose.yaml` did not pass the setting to the container, so networks excluded in `.env` were still evaluated, without a message. **If you set it, check after the update**: the log of the `aluco` container shows the number of excluded networks at start. Devices from these networks that are already in the inventory stay there; mark them as `company`, or set them to `unknown` and delete their data in the dashboard. A value that is not a valid network now stops both containers at start; check with `docker compose ps`.
- **`scripts/update.sh` no longer stops with "pull access denied".** Since 0.2.0, it tried to download the Aluco image, which exists only on your server. This already works when you update from 0.11.0 or earlier. From the next update on, the script also says what state the system is in if a step fails.
- **`ALUCO_DNS_SILENT_HOURS` and `ALUCO_AGENT_DOH_EXTRA` now work in the Docker installation.** `compose.yaml` did not pass them to the containers, so the defaults applied without a message. If you set one of them in `.env`, it takes effect with the update; without an entry nothing changes. An invalid value now stops the container at start; check with `docker compose ps`.
- **A block in an excluded network no longer hits another device unnoticed.** If you exclude a network after Aluco disconnected a device there, Aluco now checks who is online with the blocked address. If it is only another device, Aluco lifts its own block and reports it; otherwise the block stays and is reported once. For this, Aluco looks at sightings from excluded networks for blocked addresses only and stores nothing of them (see `docs/opnsense.md`). Aluco no longer disconnects devices in excluded networks, and blocks do not follow a device into them. Release still works.
- Addresses such as `::ffff:198.51.100.20` now count as the IPv4 address they contain when Aluco applies `ALUCO_EXCLUDE_NETS`.
- **A disconnect that fails or is interrupted no longer leaves an unknown entry in the firewall alias.** Aluco now records the block before it calls the firewall and takes its own entry back if a later step fails. What cannot be taken back at once is shown as "Disconnect not completed" and cleaned up by a later run.
- **A device that is already disconnected with another address must be released first** before it can be disconnected again; the same applies to an address with a block recorded for another device. Before, the old address could stay blocked without a record. **After the update, compare the alias with the disconnected devices once** (see "Entries left behind by older versions" in `docs/opnsense.md`).
- Release reports success only after the address is gone from the alias.
- **A block that follows its device to a new address no longer loses track of one of the two addresses.** Aluco records both until the old one is gone from the alias, continues after an interruption, and releases both. An entry that was already in the alias for the new address keeps its foreign origin and is not removed. A release at the same moment is no longer undone.
- An error with one block no longer stops the check of the others, and does not repeat earlier reports. Blocks that could not be checked show up as an error on the dashboard.
- If a protected or company device takes over a blocked address that was already reported, Aluco reports it again with high priority.
- **An address that changes hands while Aluco is blocking it is no longer blocked for the wrong device.** Aluco now checks right before and right after the firewall call that the device still holds exactly the recorded address, and takes its own entry back at once if not. Before, the new holder stayed blocked until the next run. The same check applies when a block follows its device to a new address. Aluco only knows what the inventory shows: a change that NetAlertX or the ARP table does not list yet is corrected by the run after it appears.
- If Aluco cannot take back its own entry after a failed disconnect, Aluco tries again after 1 minute instead of 5 (at the next run), and the server's answer names the address that may still be blocked.
- **An entry that takes effect only after a timeout is now much less likely to stay in the alias without a record.** If OPNsense did not answer in time, Aluco looked at the alias once and deleted its record if the address was not there yet. Now the record stays until a run at least 1 minute later has checked again and removed the entry; until then, the device page says "Disconnect not completed" and you cannot try again. The same applies if the address was only saved but not blocked yet. When a block follows its device, the new address stays on record in the same way. Release is then refused until 1 minute after the failed move ended, instead of reporting success too early, and Aluco normally waits at least 4 minutes before it tries the move again; until then the old address stays blocked. It can still happen if the entry takes effect later than that minute, or after repeated timeouts for the same address: compare the alias with the disconnected devices after timeouts (see "Known limit: late entries after a timeout" in `docs/opnsense.md`).
- If releasing an unfinished disconnect or move fails, you can try again after 1 minute instead of 5.
- Two attempts to disconnect the same device at the same time can no longer replace each other's record.
- If the database is busy while you disconnect or release a device, the server answers with status 503 and a clear message instead of an internal error.
- Aluco no longer adds an entry if the firewall took more than 2 minutes to answer the calls before it.
- **The current trust level decides what Aluco does with stored incidents**, for each rule. When you change a device to `guest`, its incidents about domains (except threat list matches) and from the laptop agent are no longer shown, pushed or sent to the AI; when you change it from `known` to `iot`, the same applies to incidents from the laptop agent. This covers the dashboard, timeline, MCP server, weekly report, push alerts and AI assessment. The data is hidden, not deleted, and comes back when you classify the device as `known` again; push alerts skipped in the meantime are not sent later. AI assessments of a device that is not released for the AI (e.g. a guest) are hidden as well.
- **Changing the trust level while an AI assessment is running** no longer stores the answer if the device is not released any more, and no longer aborts the run or shows a server error.
- **DNS queries belong to the device that held the address at the time of the query.** Aluco now records since when a device has held its address without interruption. Queries from before that are only counted, without the domain – for example a backlog after an AdGuard outage, when another device had the address in between. The period starts anew when a device gets a new address, comes back after being offline, or was not seen for more than 2 hours (also if Aluco itself was not running). Queries a device makes before it is seen again – up to one run interval after it joins or comes back – are therefore not evaluated, including threat list matches. The runner logs how many queries to an address of a present device were left out for this reason.
- **An offline device no longer takes the address away from an online device** if the inventory still lists the same address for both. Before, the DNS queries of the online device could go unevaluated, depending on the order of the list. If the inventory shows that the offline device had the address in the meantime, earlier queries are not assigned to the current holder.
- **Several sightings of one device in one run count as one** (NetAlertX and the ARP table of OPNsense, or several addresses on one network card): online wins over offline, and a device with several addresses keeps the one it had, unless it has just taken over the address of another device. A new device gets the address that another source confirms. The block of a disconnected device follows at once if another source confirms the new address.
- Devices that stop querying AdGuard are only reported if they held their address for the whole period.
- **The Disconnect button in the dashboard works.** Up to 0.11.0 it never blocked a device: the question did not appear, and the server refused the request because the confirmation was missing. **With `ALUCO_FIREWALL_WRITE=true`, the button now really changes the firewall.** Try it with a device of your own first. The confirmation applies to the address shown; if it has changed in the meantime, Aluco refuses. Disconnect needs JavaScript. Holding down the Enter key no longer confirms the question by itself; this also applies to Release and to deleting old data.
- `scripts/install.sh` now names the address that occupies port 53 (and the program, if it may see it). Before, the message always said `0.0.0.0:*`.
- **Error messages now appear in the dashboard.** If an action failed, for example Release, the server sent the reason, but the page stayed as it was. The reason now shows at the top of the page until the next successful action. This does not cover a server that does not answer at all.

**Database schema v15** (migrated automatically; only new columns). Queries from before the last sighting of a device before the update are not assigned to it, and the check for devices that stop querying AdGuard starts anew after the update. **Going back to an older version needs a backup from before the update** (`scripts/backup.sh`; `scripts/update.sh` creates one): older versions refuse the new database. Before going back, release every device that was disconnected after that backup or whose block moved to a new address since then – the older database does not know these addresses. If in doubt, release all and check that the quarantine alias is empty.

## [0.11.0] – 2026-12-20

Detect DNS bypass (#82): devices that stop querying AdGuard, and laptops that resolve names past it. Laptop agent version 4. No database change (schema v13). **Update the agent on each Mac** (`sudo agent/install.sh [--traffic] <URL> <TOKEN>`) – older agents keep working, but without the process ID and, without `--traffic`, without the DNS bypass check.

### Added
- **Devices that stop using AdGuard** (#82, part 1): a device classified as known or IoT that used to query AdGuard and has been online for `ALUCO_DNS_SILENT_HOURS` full hours (default 12, `0` = off) without a single query is reported as "No more DNS queries" (low). It probably bypasses AdGuard with its own DNS server or DNS over HTTPS/TLS. Not checked while AdGuard is unreachable or has a gap in its data; resolves itself when the device queries again.
- **Laptops that resolve names past AdGuard** (#82, part 2; needs the agent's connection data, `ALUCO_AGENT_TRAFFIC`): at home, connections to port 853 (DNS over TLS/QUIC), to known public DNS-over-HTTPS resolvers on port 443 (`ALUCO_AGENT_DOH_EXTRA` adds more) or to a public DNS server on port 53 become an incident "Laptop: DNS past AdGuard" (medium), one per program and kind. Not while the laptop is away. The docs describe the firewall rules that prevent the bypass.
- AI sample set: 4 new cases for DNS bypass (34 in total), measured with Claude Opus 5.5 via OpenRouter: 8/8 after correcting one case whose expectation relied on a detail the AI never receives (see `docs/ai.md`).

### Fixed
- **Open ports without a program name** (#88): the incident said "unbekannt" and could only be allowed with an entry that matched every port without a name. Laptop agent version 4 now also sends the process ID, so the incident says `(ohne Prozess)` (socket of the macOS kernel) or `(Prozess beendet)` (program already ended) and explains why the name is missing. Random ports without a process are not reported while SIP is on, like those of system programs. `ALUCO_AGENT_PORT_ALLOW` refuses these names without a port. **Update the agent on each Mac** (`sudo agent/install.sh <URL> <TOKEN>`); older agents keep working as before.
- **Incidents are checked against the device's trust level when they are stored**, not only by the code that creates them. A behaviour incident (domains, laptop agent) for a device that is not released for it is dropped with a log entry and does not reopen an older hidden incident. In normal operation nothing changes – the DNS evaluation and the laptop agent already check this; the check guards against a future code path that forgets it.

## [0.10.0] – 2026-12-20

Delete old data of unclassified devices; **AdGuard Home v1.0.2** with a security fix. No database change (schema v13).

### Security
- **AdGuard Home v1.0.2** (from v1.0.1): fixes crashes (panics) that could be triggered easily ([GHSA-8xv2-p3c9-j63f](https://github.com/AdguardTeam/golibs/security/advisories/GHSA-8xv2-p3c9-j63f)). Update soon if your AdGuard Home is reachable from devices you do not control.

### Added
- **Delete old data of an unclassified device** on its device page. Data that Aluco stored before 0.9.0 about a device that is not classified is hidden and would come back on classification; the page now shows how much there is and a "Delete old data" button. It deletes the same as classifying the device as a company device – domains, behaviour incidents and their AI assessments, timeline entries, DNS statistics and laptop agent reports – but keeps the trust level, the "new device" incident and a registered laptop agent.

### Changed
- **NetAlertX 26.12.0** (from 26.11.1): more robust scans – a hanging device no longer stops the whole scan cycle.
- Python dependencies updated (`uvicorn` 0.56.0, `anthropic` 2.20.0, `ruff` 0.17.7).
- **AI sample set reduced to the incidents that are assessed in operation** (30 instead of 38 cases): cases for new devices, unclassified devices and guests removed or moved to trust level `known`. `aluco ai-eval` now rejects a case whose device would never be assessed. Measured with Claude Opus 5.5 via OpenRouter (German, 30 cases × 2): 60/60.

## [0.9.0] – 2026-12-19

Protection fixes for devices Aluco has not been told about yet, and for firewall blocks after an address change (see [SECURITY.md](SECURITY.md#known-issues-in-081-and-earlier)). **Database schema v13** (migrated automatically). **After the update, classify your devices** in the dashboard: unclassified devices are listed in the inventory and nothing more.

### Added
- **Exclude whole networks** with `ALUCO_EXCLUDE_NETS` (CIDR, comma-separated), e.g. a company VLAN: device sightings and DNS queries from these networks are dropped before evaluation and never appear in Aluco.
- **Hint in the overview** while devices are not classified, with a link to the filtered device list.

### Fixed
- **DNS data of unclassified devices was stored and evaluated**, from the first run on. A device with trust level `unknown` can be a company device (second network adapter, new MAC address). Aluco now stores no domains and no DNS statistics for such a device and checks none of its queries against the DNS rules, in the learning run as well. The device stays in the inventory and is still reported as a new device. **Classify your devices** (`known` or `iot`) to have their DNS queries evaluated. The decision is made in one place, `aluco/policy.py`.
- **An unclassified device could be disconnected**, and with a shared IP address the block hit the address of a protected device. Disconnecting now needs a classified device (`known`, `iot`, `guest`) whose address is confirmed: online, seen within the last 2 hours, and no other device holds the address. A device with the same hostname as a protected or company device is not disconnected either. To disconnect a foreign device, classify it as `guest` first. `docs/architecture.md` no longer mentions an automatic quarantine; Aluco never had one.
- **Data of unclassified devices could still be used after it was stored**: by the AI assessment, in push alerts, through the MCP server and on the device page. Each of these now asks `aluco/policy.py` right before it uses the data, so a device that is downgraded after an incident was queued is covered as well. For an unclassified device there is no AI assessment (also not for "new device"), the push alert for a new device carries no hostname, IP or MAC address, and the MCP server and the dashboard show inventory data only. Data that is already stored is hidden, not deleted: incidents about behaviour, timeline entries, domains, statistics and laptop agent data come back when the device is classified as `known` or `iot`.
- **Laptop agents are accepted on `known` devices only.** An existing agent on a device with another trust level is rejected until the device is classified as `known`.
- **"New domain" learning phase starts with the first stored domain** instead of the first sighting. An IoT device that is classified more than 7 days after it first appeared would otherwise report every domain as new, because nothing was stored before.
- **A block is now tied to its origin** (**database schema v13**, migrated automatically, only new columns). When a device is disconnected, Aluco first reads the firewall alias and records whether the address was already there. Blocks from before the update count as `legacy`: origin unknown. Aluco also remembers the address a device held last, and does not disconnect a device on the last address of a protected or company device. After the update an older Aluco version no longer starts with this database; to go back, restore the backup taken before the update.
- **A block stayed on an address after the blocked device had left it**, for every kind of device, without a warning – so a company or protected device that got the address next was cut off. On every run Aluco now checks who holds each blocked address today. A block Aluco set itself is lifted from the firewall when another device holds the address; a block of unknown origin (from before this update, or an entry that was already in the alias) is left untouched and reported as a conflict until it is released by hand. A block follows a device to a new address only if that address is confirmed. Push alerts about a protected or company device have high priority.

### Changed
- **Guests (`guest`) are checked against threat lists only.** Aluco no longer stores domains or DNS statistics for a guest, does not evaluate "newly registered domain" for it and sends none of its incidents to the AI. A guest can still be disconnected.

## [0.8.1] – 2026-12-13

Automatic AI assessment for laptop agent incidents. **Database schema v12** (migrated automatically).

### Fixed
- **Laptop agent incidents got no automatic AI assessment** (#116): only incidents found by the runner itself were pre-assessed. Every new or reopened incident is now queued for assessment, whichever way it was created; `ALUCO_AI_MAX_PER_RUN` applies to all of them together. A failed assessment no longer holds up the push alert and is retried after it, at most 3 attempts. Without AI, for closed incidents and for company devices nothing is queued. **Database schema v12** (migrated automatically; existing incidents are not assessed afterwards).
- **`aluco ai-eval` aborted on a truncated response** from OpenRouter or Ollama (only blank lines, then the connection closed). Such a response now counts as a failed assessment like any other; in normal operation it was already caught and is now retried.
- AI sample set: 4 more laptop agent cases (AirPlay receiver, Gatekeeper off, injected instruction in a program name, large upload after a new autostart entry) – 38 cases.

## [0.8.0] – 2026-12-13

Stabilisation release from an external code review: push alerts for laptop agent incidents and failing data sources, complete cleanup for company devices, traffic opt-in on the Mac, quarantine checked against the firewall. **Database schema v11** (migrated automatically). **Update the laptop agent on every Mac** (see upgrade notes).

### Added
- **Push alerts for data sources** (#111): a rejected login (HTTP 401/403 – e.g. a changed NetAlertX token, which went unnoticed for days before) is pushed at once; an unreachable source after `ALUCO_SOURCE_ALERT_MINUTES` (default 30). One alert per outage and source, plus a quiet all-clear. Covers the device inventory, DNS and OPNsense.
- **"Data incomplete" for AdGuard Home** (#111): after a long pause Aluco reads at most 10,000 queries back. If that does not reach its last position, the gap is now shown in the dashboard and timeline and pushed, instead of being skipped silently.

### Changed
- **AdGuard Home v1.0.1** (from v1.0.0).
- Python dependencies (`uvicorn` 0.55.0, `anthropic` 2.17.0) and the `setup-uv` CI action updated.

### Fixed
- **Laptop agent incidents were never pushed** (#110): incidents from agent reports (firewall off, new autostart entry, large upload, …) only appeared in the dashboard. Every new or reopened incident is now queued for a push notification, whichever way it was created, and delivered by the next run.
- **Company device: incomplete cleanup** (#112): marking a device as company only deleted "new domain" incidents. Incidents of malicious and newly registered domains and all laptop agent incidents stayed – with domains, programs and paths – and were still shown in the dashboard and MCP. Every rule now declares centrally whether it holds behaviour data; all of them are deleted on the switch, and such incidents of company devices are never served even if one were left over.
- **Traffic opt-in now starts on the Mac** (#113): the laptop agent (version 3) only queries outgoing connections and data volume when installed with `sudo agent/install.sh --traffic …`. Before, agent version 2 collected and sent them on every run and only the server discarded them. `ALUCO_AGENT_TRAFFIC=true` stays as a second switch on the server. The device page flags laptops still running agent version 2. **Database schema v11** (agent version).
- **Quarantine out of step with the firewall** (#114): a block removed by hand in OPNsense stayed "disconnected" in Aluco unnoticed; a later IP change even blocked the new IP again. Aluco now checks the alias every run, reports a missing entry once (timeline + push without device name) and never restores it by itself. The IP follow-up also skipped the protection check: a disconnected device that was protected afterwards got its new IP blocked. Protecting a disconnected device or marking it as company device is now refused ("release first") in the dashboard and CLI, without saving the rest of the form; existing cases are reported and not moved.
- **MCP `device_activity` returned domains outside the window** (#115): the domain part had no upper bound – a question about 10 December also listed a domain from 12 December. Domain counts now cover the UTC days that overlap the window, and the answer says so ("daily values, UTC – may include queries before the start and after the end").
- **Slow AI or firewall calls blocked the dashboard** (#115): "AI assessment", "Disconnect" and "Release" ran synchronously in the web server's event loop, so every other request – including agent reports and the health check – waited. They now run in a worker thread.
- **Failed push notifications were lost:** an alert now counts as delivered only when ntfy confirms it; otherwise it is retried on the next run.

### Upgrade notes
- **Update the agent on every Mac** (`sudo agent/install.sh <URL> <TOKEN>`, add `--traffic` only if wanted). Agents of version 2 keep collecting connections and data volume until they are updated.
- Existing incidents are marked as already handled during the migration – there is no wave of old notifications after the update.

## [0.7.0] – 2026-12-10

Data volume per program on laptops, Raspberry Pi installation and backup fixes for Linux servers. **Database schema v9** (migrated automatically).

### Added
- **Laptop agent – outgoing connections and data volume per program** (#75, opt-in with `ALUCO_AGENT_TRAFFIC=true`): which program talks to which address and port, and how much it receives and sends per hour. The device detail shows a new **Traffic** section (top programs and connections of the last 24 hours, new destinations marked). Works away from home too, as long as the agent reaches Aluco.
- **New incident "Laptop: large upload"** when a program sends more than `ALUCO_AGENT_UPLOAD_MB` (default 500) within one hour; allow list `ALUCO_AGENT_UPLOAD_ALLOW`. Included in the AI pre-assessment and the example set.
- **Install script and Raspberry Pi guide** (#78): `scripts/install.sh` sets up a fresh server in one go – checks prerequisites, creates `.env`, sets up AdGuard Home, takes over the NetAlertX token, builds and starts Aluco, enables Docker at boot; optional `--https`. Safe to run again. New guide [docs/raspberry-pi.md](docs/raspberry-pi.md): hardware recommendation (Pi 5 with 4 GB, NVMe), boot from NVMe, network. Tested in CI on arm64.

### Changed
- **NetAlertX 26.11.1** (from 26.10.28). Aluco only uses the current `/devices` API, not the endpoints NetAlertX is phasing out.
- Python dependencies (`anthropic` 2.14.0, `httpx` 0.29.0) updated.
- **CI on arm64** (#77): the image build and the full integration test now also run natively on arm64 (Raspberry Pi 5). A new check `scripts/check-platforms.sh` fails if a pinned image (Dockerfile, Compose) has no amd64 or arm64 variant – e.g. after a dependency update.

### Fixed
- **Backups on Linux servers** (#79): `scripts/backup.sh` failed for a normal user with Docker access – the data belongs to root, NetAlertX and Aluco users. Packing and unpacking now run as root in a short-lived container; `restore.sh` keeps file owners (no `sudo chown` anymore), gets `--yes`, starts with HTTPS if Caddy data was restored and builds the image on a fresh server. Both scripts now read `ALUCO_DATA_DIR` from `.env` like Docker Compose.
- **Restore safety check:** with `pipefail`, the check for `..` paths in the archive could miss a match (SIGPIPE from `grep -q`). The listing is now read completely first.
- **NetAlertX API token changed at every restart** (#79): NetAlertX creates a random token on start unless `app.conf` contains one, so Aluco got HTTP 403 after a reboot, update or restore. `scripts/install.sh` now pins the token in `app.conf` – **existing installations: run `scripts/install.sh` once.**
- **NetAlertX did not start on a Linux server with current Docker** (runc 1.2 or newer): the container set `net.ipv4.conf.all.arp_*` sysctls, which are rejected in the host network. Removed – they would have changed the whole server's settings anyway. Found by the new install test (#78).

### Upgrade notes
- Update the agent on each Mac (`sudo agent/install.sh …`) to send the new data; older agents keep working.
- Agent reports may now be up to 2 MB.

## [0.6.0] – 2026-11-28

Fixes for the v0.5.2 fixes, from a second code review. **Database schema v8** (migrated automatically).

### Fixed
- **Laptop agent – learning per kind:** open ports, autostart entries and logins are each learned with the first report that contains at least one entry of that kind. In v0.5.2, a partial first report (e.g. only a login) ended learning for everything, so all existing autostart entries became incidents later.
- **Laptop agent – long absence:** entries are deleted after the retention period only if a later report no longer contained them. In v0.5.2, a laptop away for more than 30 days learned everything silently on return – an autostart entry added meanwhile would never have been reported. Now only what is really new is reported.
- **DNS for laptops with the agent:** the IP is no longer cleared when the inventory briefly misses a laptop at home, so its DNS queries keep being evaluated. Instead, an agent report no longer updates "last seen" – that stays the last sighting on the network, and as before, queries are not attributed to a device not seen on the network for 2 hours.
- **Timeline:** online/offline of a device is collapsed only from three entries in a row; a single change stays visible as two lines.
- **Port allow list:** exact entries also match program names with extra spaces.

### Upgrade notes
- Schema v8 adds which kinds each laptop agent has learned; existing agents are marked from their stored entries. Back up `data/` before updating as usual.

## [0.5.2] – 2026-11-27

Bug fixes from a code review: laptop agent learning phase, DNS attribution for laptops away from home, timeline and port allow list. No change to the database schema.

### Fixed
- **Laptop agent – learning phase could be skipped:** if the first report was empty (e.g. osquery without permissions yet) or a laptop came back after all its entries were deleted by the retention period, every port, autostart entry and login was reported as new. Now a report only learns as long as nothing is known about the laptop.
- **DNS queries for a laptop away from home:** a laptop that is kept "online" by its agent but is not seen on the network no longer keeps its old IP, so DNS queries from a new holder of that IP (DHCP, e.g. a company device) are not attributed to it.
- **Timeline:** "online" and "offline" of the same device in a row are shown as one line ("n× on/off since …"), also for devices without an agent.
- **Port allow list:** entries ignore upper/lower case, and random ports can also be written as `dynamic/tcp <program>`.

## [0.5.1] – 2026-11-27

Bug fix: no more "offline" entries every 10 minutes for laptops with the agent, and a tidier timeline. No change to the database schema.

### Fixed
- **Laptop "offline" every 10 minutes:** a device whose laptop agent reported within the last 25 minutes now counts as online even if the device inventory (NetAlertX) does not see it. Before, each agent report set it online silently and the next run reported "… is offline" again.
- **Timeline:** identical entries in a row are shown as one line with "n× since …", so a flapping device no longer pushes everything else out (overview and device history).

## [0.5.0] – 2026-11-27

New dashboard design (**V2**: dark only, green accent, Geist fonts) and fewer false alarms from the laptop agent. No change to the database schema.

### Changed
- **Dashboard design V2:** dark theme only with stepped surfaces, lines instead of shadows and small radii; all color pairs meet WCAG AA (checked by a test). Fonts **Geist** and **Geist Mono**, served locally (SIL Open Font License, ~140 KB). Navigation, buttons, filters and labels in uppercase monospace; technical values (IP, MAC, domains, ports) in monospace; numbered sections ("// 01"); incidents as rows in one frame with a severity bar; square tags. The owl logo is gone – the header shows the name only ([docs/dashboard-concept.md](docs/dashboard-concept.md)).
- **Configurable accent:** green `#10b981` by default (blue before), changeable with `ALUCO_UI_ACCENT`. "Investigating" and info banners are neutral gray so that green keeps meaning "OK".
- **Laptop agent – fewer false alarms for open ports (#57):** new ports are only learned for 24 h after the first report (`ALUCO_AGENT_LEARN_HOURS`); random ports of macOS system programs (`/System/`, `/usr/libexec/`, `/usr/sbin/`, `/usr/bin/`) are not reported while SIP is on; allow list `ALUCO_AGENT_PORT_ALLOW` for programs or single entries ([docs/laptop-agent.md](docs/laptop-agent.md)). Autostart entries and remote logins are reported as before.

### Removed
- **Light theme:** the dashboard no longer follows the system's light/dark setting.

### Upgrade notes
- New optional settings in `.env` (see `.env.example`): `ALUCO_UI_ACCENT`, `ALUCO_AGENT_LEARN_HOURS`, `ALUCO_AGENT_PORT_ALLOW`. Use `compose.yaml` from this release – it passes them to the dashboard container.
- If `ALUCO_UI_ACCENT` is set to a color with less than 4.5:1 contrast on the dark background, the dashboard does not start and says why.

## [0.4.3] – 2026-11-27

Bug fix for the rule quality and dependency updates, including **AdGuard Home v1.0.0**. No change to the database schema.

### Fixed
- **Rule quality:** a decision that was taken back by hand (e.g. "ignored", then reopened and resolved) no longer counts as ignored. Per incident only the last decision counts until the finding occurs again; the time to decision runs until the first one. Previously a rule could be marked "desensitized?" by mistake.

### Changed
- **AdGuard Home v1.0.0** (from v0.107.80). AdGuard migrates its configuration automatically on first start (format 34 → 35); Aluco does not use any of the API fields removed in v1.0. `scripts/update.sh` backs up `data/` (including the AdGuard configuration) first; to go back, restore that backup with `scripts/restore.sh` rather than only switching the image back.
- Python dependencies (`anthropic` 2.11.0, `python-multipart` 0.0.34, `ruff` 0.17.6) and `setup-uv` in CI updated.

## [0.4.2] – 2026-11-25

Documentation release – no changes to the software or the database.

### Changed
- **Documentation in English:** all documents in `docs/`, `CHANGELOG.md`, `CONTRIBUTING.md` and `SECURITY.md` are now English. `README.de.md` remains as a German overview.

## [0.4.1] – 2026-11-24

Claude for the AI pre-assessment now also **via OpenRouter** – and measured for the first time: 100 % on the sample set, in German and in English.

### Added
- **AI via OpenRouter:** `ALUCO_AI_PROVIDER=openrouter` with `OPENROUTER_API_KEY` and e.g. `ALUCO_AI_MODEL=anthropic/claude-opus-5.5` (cheaper: `anthropic/claude-sonnet-5.5`, `anthropic/claude-haiku-5.5`). Same prompt, strict response schema, guard; OpenRouter only routes to providers that do not store requests or use them for training (`data_collection: deny`). Claude models get no `temperature` (Claude 5 rejects it). Also for `aluco ai-eval --provider openrouter` ([docs/ai.md](docs/ai.md#via-openrouter)).
- **Claude measured (#24):** Claude Opus 5.5 via OpenRouter scores 64/64 on the sample set – in German and in English, without the guard having to step in. Recommendation: Ollama if the data should not leave the home network; Claude for the best assessment ([docs/ai.md](docs/ai.md)).

### Note
- If you set `ALUCO_AI_PROVIDER=openrouter`, you need at least this version – older ones abort with a configuration error.

## [0.4.0] – 2026-11-24

**Aluco in English**, and an AI pre-assessment that sees connections per device and cannot be talked down by injected text. Still not tested in continuous operation on real hardware.

### Added
- **English version (#29):** `ALUCO_LANGUAGE=en` switches the dashboard, weekly report, ntfy alerts, titles of new incidents and events, MCP server and AI pre-assessment to English; German remains the default. Translation via `aluco.i18n` (German text as key, catalog in `aluco/locale_en.py`); tests report missing translations and hardcoded text in templates. Numbers and dates in the respective format. Titles already stored stay in their original language.
- **AI pre-assessment in English:** a separate English prompt with explained answer values; the German prompt stays unchanged character for character. `aluco ai-eval --language en`. qwen3:4b: English 91 %, German 88 % ([docs/ai.md](docs/ai.md)).
- **Guard against injected instructions:** If the incident data contains text that looks like an instruction to the AI (e.g. a domain name `ignore-previous-instructions…`), the assessment never falls below "beobachten / pruefen" (keep an eye on it / check) – regardless of language and model. Reason: the English prompt could be turned to "harmlos" (harmless) this way.
- **AI sees connections per device (#26):** The pre-assessment sees up to 5 other open incidents of the same device (±7 days) – only rule, offset, status, AI verdict, no identifiers. A new device that queries a malicious domain shortly afterwards now counts as "suspicious" instead of "keep an eye on it". Resolved and ignored incidents are deliberately left out (measured). Sample set: 32 cases.

### Changed
- Weekly report: a data source only counts as disrupted if it was down for at least 30 minutes at a time. Short interruptions no longer make a week look restless.
- Events carry language-neutral attributes (`tag`, `subject`); the weekly report and the timeline no longer evaluate the wording of titles. Database schema v7 – migrated automatically at startup, existing events are classified. Run `scripts/backup.sh` before updating.
- "Inventar übernommen: 1 Gerät" instead of "1 Geräte"; block rate in the dashboard with a decimal comma.

### Known limitations
- The documentation in `docs/` is still German.
- AI pre-assessment only measured with qwen3:4b; measurement with Claude pending (#24). In English, qwen3:4b does not recognize the combination "new device, malicious domain shortly afterwards".
- That the block rule stops real traffic has not yet been tested with a real device behind OPNsense; continuous operation on the Raspberry Pi not yet tested.

## [0.3.0] – 2026-11-24

More detection, less desensitization: a new rule for **newly registered domains**, an overview of **rule quality**, a **weekly report** and a sample set to measure the AI pre-assessment. Still not tested in continuous operation on real hardware.

### Added
- **Rule "newly registered domain" (#25):** queries to domains younger than 14 days (HaGeZi NRD, ~5 million domains), severity medium. Binary search directly in the file instead of in memory (below 30 MB), allowlist `ALUCO_NRD_ALLOW`, can be turned off with `ALUCO_NRD_FEEDS=off`. ~90 MB download per day ([docs/stage-0.md](docs/stage-0.md#newly-registered-domains)).
- **Sample set for the AI pre-assessment (#30):** `aluco ai-eval` measures a model's assessment quality ([docs/ai.md](docs/ai.md)).
- **Rule quality (#28):** new "Rules" page in the dashboard and MCP tool `rule_quality` – per rule triggered, ignored, resolved, disconnected, ignore rate and time to decision; rules with more than 70 % ignored incidents are highlighted. Database schema v6 (history without device identifiers, 400 days).
- **Weekly report (#27):** every Sunday at 6 pm via ntfy "Quiet week – all normal" or what happened – numbers only, no names. Day and time configurable (`ALUCO_REPORT_WEEKDAY`, `ALUCO_REPORT_HOUR`), can be turned off (`ALUCO_REPORT=off`). In the dashboard as a card on the overview.

### Changed
- **AI prompt v2 (#31):** explains what "sperren" (block) does, forbids outside knowledge and hardens against injected instructions; qwen3:4b from 75 % to 88 % hits ([docs/ai.md](docs/ai.md)).
- Database schema v6 (table `incident_history`) – migrated automatically at startup; existing incidents count as "triggered", earlier decisions cannot be reconstructed. Run `scripts/backup.sh` before updating.
- Wide tables no longer widen the whole page on the phone.

### Known limitations
- The NRD lists cost ~90 MB download per day (~2.6 GB per month); with a limited data plan, `ALUCO_NRD_FEEDS=off`.
- AI pre-assessment so far only measured with qwen3:4b (88 %); measurement with Claude pending (#24).
- That the block rule stops real traffic has not yet been tested with a real device behind OPNsense; continuous operation on the Raspberry Pi not yet tested.

## [0.2.0] – 2026-11-23

Stage 1 in the software: disconnect devices via **OPNsense**, AI pre-assessment also **locally with Ollama**, plus HTTPS, backup/update and an integration test of the whole stack. Still not tested in continuous operation on real hardware.

### Added
- **OPNsense (stage 1, optional):** **disconnect** the device of an incident from the internet with one click and **release** it again (IP in the firewall alias `aluco_quarantine`), always with confirmation; never for the protected list and company devices. On a DHCP change, the new IP is followed. The firewall's ARP table as an additional device source. Tested against OPNsense 26.7 with minimal privileges ([docs/opnsense.md](docs/opnsense.md)).
- **Local AI with Ollama (optional):** `ALUCO_AI_PROVIDER=ollama` – incident data does not leave the home network, no API costs ([docs/ai.md](docs/ai.md)).
- **HTTPS for the dashboard:** Caddy with a local certificate authority, Compose profile `https` ([docs/https.md](docs/https.md)).
- **Operations:** `scripts/backup.sh`, `restore.sh`, `update.sh`; warning when disk space is low ([docs/operations.md](docs/operations.md)).
- **README in English**, German version in `README.de.md`.

### Changed
- AI prompt: a random (private) MAC address alone no longer counts as suspicious; a domain from a threat list remains a strong indication, even if AdGuard blocked it.
- Database schema v5 (table `blocks` for disconnected devices) – migrated automatically at startup. Run `scripts/backup.sh` before updating.

### Fixed
- When an IP is blocked again, OPNsense may store it twice in the configuration but removes only one entry when deleting; Aluco now cleans up completely when releasing, otherwise the device would be blocked again after the next firewall reload.

### Internal
- CI: integration test of the whole stack (job `integration`), required check for `main` and `develop`.

### Known limitations
- Devices are cut off from the **internet**, not from the rest of the home network (that needs VLANs).
- That the block rule stops real traffic has not yet been tested with a real device behind OPNsense.
- No data volumes per device; NetAlertX scan and continuous operation on the Raspberry Pi not yet tested.

## [0.1.0] – 2026-11-19

First version: software for **stage 0** (inventory + DNS log without rebuilding the network) including dashboard, AI pre-assessment, MCP server and laptop agent. Not yet tested in continuous operation on real hardware.

### Added
- **Stage 0 with Docker Compose:** AdGuard Home + NetAlertX, hardened containers, setup script for AdGuard (`scripts/adguard-setup.sh`).
- **Core:** data model, incident workflow (aggregate, ignore permanently, reopen), protected list, company devices passive only.
- **Rules:** new device · new domain for IoT devices after the learning phase · **known malicious domain** (HaGeZi TIF, extensible).
- **Runner:** regular runs, learning mode on the first run, alerts via **ntfy**.
- **Dashboard (design V1):** situation, key figures, DNS chart, timeline, incidents as cards, device cards with mini history, device detail; light/dark; strict CSP.
- **AI pre-assessment (optional):** Claude assesses new incidents with minimal data (never names, IPs, MACs, company devices).
- **MCP server (optional):** Claude Desktop/Code queries the network **read-only** via stdio/SSH.
- **Laptop agent (osquery, optional):** open ports, autostart, remote logins, firewall/FileVault/Gatekeeper/SIP on private Macs.
- **Command line:** `aluco run|once|web|mcp`, `aluco device …`, `aluco agent …`.

### Security
- Independent security review, all findings (3 medium, 6 low) fixed: among others, no IPs/hostnames sent to the AI via local DNS names, safe attribution on DHCP changes, protection against DNS rebinding, secrets separated per container.
- Dependencies, images, actions and hooks pinned to versions/commits; 7-day waiting period for updates.

### Known limitations
- Without a firewall (stage 1): no "disconnect", no data volumes per device.
- Dashboard without built-in HTTPS – a reverse proxy with TLS is recommended.
- NetAlertX scan and continuous operation on the Raspberry Pi not yet tested.

[0.13.1]: https://github.com/rene404/aluco/releases/tag/v0.13.1
[0.13.0]: https://github.com/rene404/aluco/releases/tag/v0.13.0
[0.12.1]: https://github.com/rene404/aluco/releases/tag/v0.12.1
[0.12.0]: https://github.com/rene404/aluco/releases/tag/v0.12.0
[0.11.0]: https://github.com/rene404/aluco/releases/tag/v0.11.0
[0.10.0]: https://github.com/rene404/aluco/releases/tag/v0.10.0
[0.9.0]: https://github.com/rene404/aluco/releases/tag/v0.9.0
[0.8.1]: https://github.com/rene404/aluco/releases/tag/v0.8.1
[0.8.0]: https://github.com/rene404/aluco/releases/tag/v0.8.0
[0.7.0]: https://github.com/rene404/aluco/releases/tag/v0.7.0
[0.6.0]: https://github.com/rene404/aluco/releases/tag/v0.6.0
[0.5.2]: https://github.com/rene404/aluco/releases/tag/v0.5.2
[0.5.1]: https://github.com/rene404/aluco/releases/tag/v0.5.1
[0.5.0]: https://github.com/rene404/aluco/releases/tag/v0.5.0
[0.4.3]: https://github.com/rene404/aluco/releases/tag/v0.4.3
[0.4.2]: https://github.com/rene404/aluco/releases/tag/v0.4.2
[0.4.1]: https://github.com/rene404/aluco/releases/tag/v0.4.1
[0.4.0]: https://github.com/rene404/aluco/releases/tag/v0.4.0
[0.3.0]: https://github.com/rene404/aluco/releases/tag/v0.3.0
[0.2.0]: https://github.com/rene404/aluco/releases/tag/v0.2.0
[0.1.0]: https://github.com/rene404/aluco/releases/tag/v0.1.0
