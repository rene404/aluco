# Security

## Reporting a vulnerability

Please **do not** open a public issue. Instead, report it via GitHub:
**Security → Report a vulnerability** ([private report](https://github.com/rene404/aluco/security/advisories/new)).

Helpful: affected version or commit, steps to reproduce, possible impact.

You will usually get a response within 7 days. Aluco is a hobby project without warranty.

## Supported versions

Only the latest release (see [CHANGELOG.md](CHANGELOG.md)); fixes land in `develop` and come with the next release.

## Known issues in 0.9.0 to 0.11.0

Points 1 to 5 and 7 are fixed in 0.12.0, point 6 in 0.10.0. The fixes for blocks were tested with a simulated firewall; disconnecting, releasing and a block that follows an address change also once with OPNsense 26.7 in a virtual machine. "Disconnected" means that new IPv4 connections are blocked, those from the internet to the device only with the second firewall rule from [docs/opnsense.md](docs/opnsense.md#setup-in-opnsense); existing connections and IPv6 are not blocked. For point 2, one limit remains: after a timeout of the firewall, an address can in rare cases still stay blocked without a record (see [docs/opnsense.md](docs/opnsense.md#known-limit-late-entries-after-a-timeout)). Older versions have further issues, see below.

1. **`ALUCO_EXCLUDE_NETS` has no effect in the Docker installation.** `compose.yaml` does not pass the setting to the container. Networks you excluded in `.env` are still monitored, without a message.
2. **A firewall block can hit another device.** A block applies to an IP address. If the address changes hands, the new device can be cut off from the internet, in some cases without a report. A failed or interrupted disconnect can leave an address blocked that Aluco has no record of. This only concerns blocks that were set without the button in the dashboard (see 5), for example by a direct request to the server.
3. **DNS queries can be assigned to the wrong device** if an address changed hands since the last run. After an outage of AdGuard Home, this can affect many queries.
4. **Lowering the trust level does not cover stored incidents.** After you set a device to `guest`, its earlier incidents can still be shown or pushed. After you change it from `known` to `iot`, earlier incidents from the laptop agent can also still be sent to the AI.
5. **The Disconnect button in the dashboard does nothing.** The server refuses the request because the button does not send the confirmation, and the dashboard shows no message. The device stays online. If you tried to cut a device off with it, assume that it still has internet access. Older versions are affected as well.
6. **0.9.0 installs AdGuard Home v1.0.1**, which can be crashed easily ([GHSA-8xv2-p3c9-j63f](https://github.com/AdguardTeam/golibs/security/advisories/GHSA-8xv2-p3c9-j63f)). Fixed in 0.10.0.
7. **The dashboard can be made slow or unavailable without logging in** ([CVE-2026-149228](https://github.com/Kludex/python-multipart/security/advisories/GHSA-qj86-fwff-p8c8) in python-multipart, medium). This concerns anyone who can reach the dashboard; only its availability is affected, no data is exposed. Older versions are affected as well.

**Until you update:**

- Make the dashboard reachable only for devices you trust.
- Do not run company devices in the monitored network, even if you excluded their network with `ALUCO_EXCLUDE_NETS`.
- Do not rely on Aluco to disconnect a device; block it in your router or firewall instead. If the dashboard shows a device as disconnected anyway, release it, and check the alias, as described in [docs/operations.md](docs/operations.md#before-updating-from-0110-or-earlier). Then remove the `OPNSENSE_*` settings if you do not need the ARP table, and run `docker compose up -d`. **Removing the settings alone does not lift any block.**

## Known issues in 0.8.1 and earlier

These are fixed since 0.9.0, except for the issues listed above. Points 3 and 4 only concern blocks that were set without the button in the dashboard (see 2 and 5 above). They all concern home networks in which a device can appear that Aluco has not been told about yet – most of all a company laptop that connects through a second network adapter (new MAC address).

1. **Unclassified devices were evaluated.** Aluco stored and evaluated the DNS queries of every device that was not marked as a company device, from the first run on – including devices with trust level `unknown`.
2. **Their data left the device page.** Domains of such a device could reach the AI assessment, push alerts (with device name and domain), the MCP server, and a laptop agent could run on it.
3. **An unclassified device could be disconnected.** If it shared an IP address with a protected or company device, the block hit that device's address.
4. **Blocks stayed on an address after the blocked device had left it**, without a warning – a device that got the address next was cut off.

**Until you update:** do not run company devices in the monitored network, or do not configure the firewall connection (`OPNSENSE_*`) so that Aluco cannot disconnect anything. Set `ALUCO_NOTIFY_MINIMAL=true` if push alerts go to a public ntfy server.

**After the update** (database schema v13, migrated automatically): classify your devices in the dashboard. Data that Aluco stored about unclassified devices before the update is hidden, not deleted; it comes back when you classify the device, as far as the new trust level allows it: everything for `known`, all but laptop agent data for `iot`, only threat list matches for `guest`. To delete it, use "Delete old data" on the device page (from 0.10.0 on) or classify the device as a company device. Blocks from before the update are never lifted automatically; if another device now holds a blocked address, Aluco reports a conflict and you release it by hand.

## Operating notes

- Make the dashboard reachable only from the home network or via VPN, never directly from the internet.
- Aluco assigns DNS queries by IP address. It evaluates a query only from the time on since when the inventory has shown the device with this address without interruption; gaps of up to 2 hours between two sightings, and up to 2 hours after the last one, count as uninterrupted. If another device has the address in such a gap and the inventory does not show it, Aluco cannot notice it. The same applies to a laptop that the inventory reports as offline for less than 2 hours while its agent keeps reporting.
- While the inventory lists two devices as online with the same address, Aluco evaluates hardly any query from this address, including threat list matches: it cannot tell whose they are. If a device has several addresses, Aluco evaluates only the queries from one of them. A device that also answers for the address of another one (a sleep proxy, a shared address) may be recorded with that address if the ARP table of OPNsense is the only source, or if NetAlertX misses the device at that moment; the queries from its own address are then not evaluated.
- Give the firewall's API key only the privileges Aluco needs (block list).
