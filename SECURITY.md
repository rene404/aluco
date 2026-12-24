# Security

## Reporting a vulnerability

Please **do not** open a public issue. Instead, report it via GitHub:
**Security → Report a vulnerability** ([private report](https://github.com/rene404/aluco/security/advisories/new)).

Helpful: affected version or commit, steps to reproduce, possible impact.

You will usually get a response within 7 days. Aluco is a hobby project without warranty.

## Supported versions

Only the latest release (see [CHANGELOG.md](CHANGELOG.md)); fixes land in `develop` and come with the next release.

## Known issues in 0.8.1 and earlier

These are fixed in `develop` and will ship with 0.9.0. They concern home networks in which a device can appear that Aluco has not been told about yet – most of all a company laptop that connects through a second network adapter (new MAC address).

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
