# OPNsense: disconnecting devices (stage 1)

As of: 2026-12-27 · Tested with OPNsense 26.7 in a virtual machine, not on real hardware (see [What the tests cover](#what-the-tests-cover)) · Prerequisite: OPNsense as the firewall between the ISP router and the home network

With OPNsense, Aluco can **block new IPv4 connections of a device to the internet** ("Disconnect") – always manually, with confirmation, never for devices on the protected list or company devices. Technically, Aluco adds the device's IP address to a firewall alias; one rule blocks connections from this alias towards the internet, a second one blocks connections from outside to it. In addition, the firewall's ARP table provides the devices on the network.

**Limits – "disconnected" does not mean completely offline:**

- **Existing connections continue.** OPNsense blocks only new connections. A running upload or a remote session goes on until it ends. Aluco does not end it, but you can, see [End existing connections](#end-existing-connections).
- **IPv6 is not blocked.** Aluco adds only the IPv4 address to the alias, and the default rules of OPNsense allow IPv6 from the LAN. If your network has IPv6, the device can still reach everything that is available over IPv6. The rules below also cover IPv6, but that has no effect as long as the alias contains no IPv6 address.
- **New connections from outside need the second rule.** If a port forwarding or another rule allows access to the device from the internet (e.g. remote access to a camera), the first rule does not stop it: new connections from outside still reach the disconnected device. Only the [second rule](#setup-in-opnsense) blocks them, and only over IPv4. Without such a permission, OPNsense blocks access from outside by default.
- **The home network stays reachable.** Traffic between devices on the same network bypasses the firewall. Real isolation needs VLANs (roadmap).

## Setup in OPNsense

1. Create two **aliases**: *Firewall → Aliases → +*, type **Host(s)**, **Save** after each one, then **Apply**.
   - `aluco_quarantine`, content empty. Aluco fills it.
   - `aluco_server`, content: the IP address of the Aluco server (type it and press Enter).
2. **First rule, from the device:** *Firewall → Rules*, choose **LAN** in the interface filter at the top left, then **+**. Set these fields and leave the others as they are:

   | Field | Value |
   |---|---|
   | Description | `Aluco quarantine` |
   | Interface | **LAN** |
   | Action | **Block** |
   | Direction | **In** |
   | Version | **any** (IPv4 and IPv6) |
   | Source | `aluco_quarantine` |
   | Invert Destination | ticked |
   | Destination | `aluco_server` |

   This blocks everything except the Aluco server (otherwise Aluco no longer sees the device). If the device uses a different DNS server behind the firewall, you can add a rule before it that allows these requests.
   - **Check that Interface shows LAN** before you save. It is filled in only if the interface filter is set to LAN. Without an interface, OPNsense creates a floating rule for all interfaces.
   - **Move the rule before every rule that allows traffic from the LAN**, including "Default allow LAN to any rule" and "Default allow LAN IPv6 to any rule": tick the checkbox of the new rule, then press the arrow **Move selected rule before this rule** in the row of the first of these rules. A new rule is placed after the default rules and has no effect there. Entering sequence 1 is not enough: the default rule can have the same number.
   - **Check floating and group rules as well.** OPNsense evaluates them before the rules of the LAN interface. If one of them allows traffic from the LAN, that traffic gets through in spite of the block. Change that rule, or create the block rule as a floating rule before it.
   - **Do not rely on the order in the rule list.** It can differ from the order OPNsense has loaded. Then the device stays online although Aluco shows it as disconnected.

   **Second rule, to the device:** press **+** again.

   | Field | Value |
   |---|---|
   | Description | `Aluco quarantine (to device)` |
   | Interface | **LAN** |
   | Action | **Block** |
   | Direction | **Out** (from the firewall into the LAN) |
   | Version | **any** |
   | Source | **any** |
   | Destination | `aluco_quarantine` |

   It blocks **every** new connection that goes through the firewall to the device: from the internet, from VPN users, from other internal networks and from the firewall itself. Devices on the same network still reach it. Replies to connections that are still allowed are not affected. With the default rules, it does not have to be moved. If you have rules of your own with direction **Out** or **Both** that allow traffic into the LAN, it must be before them. If the Aluco server is on a different network than the device, this rule also blocks new connections from Aluco to the device; to allow them, tick **Invert Source** and choose `aluco_server` as the source (not tested).

   **Other internal networks:** both rules apply only to devices on **LAN**. If Aluco sees devices on other interfaces (e.g. a guest or IoT network), create both rules for each of these interfaces as well, in the same order (not tested). Otherwise Aluco shows such a device as disconnected although it is not blocked.

   **Before you apply, check both rules in the list:** `aluco_quarantine` must be the **source** of the first rule and the **destination** of the second one. If it is missing there, the rule blocks all devices on the LAN, not only disconnected ones.

   Then press **Apply**. **Test the rules** once Aluco is configured, see [Test the rule](#test-the-rule).
3. **User for Aluco** with minimal privileges: *System → Access → Users → +* · username `aluco` · tick **Scrambled Password** (Aluco uses only the API key) · **Privileges**: **Diagnostics: PF Table IP addresses** (add and remove entries in the alias), **Firewall: Aliases** (read the alias) and – for the ARP table – **Diagnostics: ARP Table**. *Firewall: Alias: Edit* is **not** needed. Save, then press **Create and download API key for this user** in the row of the user and confirm → the file with key and secret is downloaded.
4. **Fingerprint** of the firewall certificate (OPNsense usually uses a self-signed one):
   ```sh
   echo | openssl s_client -connect <firewall>:443 2>/dev/null | openssl x509 -noout -fingerprint -sha256
   ```

### Change an existing setup

If you set up the rule with an earlier version of this guide, it covers only IPv4, and the second rule is missing.

1. Create the alias `aluco_server` as in step 1, then **Apply**.
2. Edit the existing rule "Aluco quarantine": **Version** to **any**. Under **Destination**, choose `aluco_server` **and deselect "Single host or Network"**: the list allows several entries, and the old address stays selected otherwise. Leave **Invert Destination** ticked and save. If OPNsense says "Destination address type should match selected TCP/IP protocol version", the IPv4 address is still selected.
3. Create the second rule as in step 2. **Check that Interface shows LAN** before you save. Then **Apply** and [test the rules](#test-the-rule).

If a device is already disconnected, connections from outside that exist at this moment continue; [end them](#end-existing-connections) afterwards.

The second rule is the important part: it closes the way from outside. The change to **any** has no effect yet, because Aluco adds no IPv6 addresses.

## Configure Aluco (`.env`)

```sh
OPNSENSE_URL=https://192.0.2.1
OPNSENSE_API_KEY=…
OPNSENSE_API_SECRET=…
OPNSENSE_CERT_SHA256=AB:CD:…        # or OPNSENSE_CA_FILE=/path/ca.pem
OPNSENSE_ALIAS=aluco_quarantine
OPNSENSE_ARP=true                   # ARP table as device source
ALUCO_FIREWALL_WRITE=false          # true: Aluco may add and remove entries in the alias
```

Then `docker compose up -d aluco aluco-web`.

**Writing to the firewall is off by default.** With only the `OPNSENSE_*` settings, Aluco reads the ARP table and nothing else: it adds no entry to the alias, removes none, and does not check its blocks against the alias on each run. In the dashboard, **Disconnect** is disabled and **Release** is not shown; both say that `ALUCO_FIREWALL_WRITE` is off. The runner logs a warning at start. Leave `ALUCO_FIREWALL_WRITE=true` on only after you have tested the rule in a network you are authorised to change (see [Test the rule](#test-the-rule)). With it, **Disconnect** becomes active (with confirmation; it needs JavaScript in the browser). The confirmation applies to the address shown: if the device has a different address by then, Aluco refuses and you reload the page. Also, disconnected devices show **Release** in the device detail, and every run checks the blocks against the alias. A value other than `true`/`false` (or `1`/`0`, `yes`/`no`) stops the start.

For read-only use, the API key needs only **Diagnostics: ARP Table**: that is the only call Aluco makes then. Without the alias privileges, the firewall itself refuses any change. This was tested with OPNsense 26.7: reading works, and every access to the alias is refused.

### Test the rule

Use a device of your own on which you can run `curl`:

1. Set `ALUCO_FIREWALL_WRITE=true` for the test and run `docker compose up -d aluco aluco-web`.
2. On the device, run this command. It must work before you disconnect the device:
   ```sh
   curl -4 --connect-timeout 10 https://example.com
   ```
   `-4` forces IPv4. Without it, the page can load over IPv6, which is not blocked, and the rule looks ineffective although it works. Do not test in a browser or an app: it can reuse an existing connection, which continues after disconnecting. Each `curl` command opens a new one.

   If a port forwarding leads to the device, also open a connection from outside now, e.g. with a phone on mobile data (Wi-Fi off), using the public IPv4 address of your connection instead of a name. It must work as well.
3. Disconnect the device in Aluco and run the command again. It must now fail. If it only says that the name could not be resolved, the DNS server was blocked; repeat the test with an IPv4 address that answered before.
4. If you tested a connection from outside in step 2, open a **new** one now. It must fail. Without a port forwarding, this test does not check the second rule: compare its fields with the table above, especially Interface, Direction and Destination.
5. **Release** the device. Everything must work again.

If the command still works in step 3, the first rule has no effect; if the connection in step 4 still works, the second one is missing or has no effect. Release the device first, because **Release** is not available while writing is off. Then set `ALUCO_FIREWALL_WRITE=false`, run `docker compose up -d aluco aluco-web` again, correct the rule and repeat the test. The test shows only this one kind of connection: rules that allow other ports or destinations must be checked in the rule list.

**Blocks that already exist when writing is off** (for example after updating from 0.11 or earlier, where `OPNSENSE_URL` alone was enough). It is better to release them before the update, see [operations.md](operations.md#before-updating-from-0110-or-earlier):

- They stay in the alias, and Aluco keeps them on record: the device is still shown as disconnected, and it cannot be put on the protection list or marked as company device until it is released.
- They are **not checked** any more. If another device gets a blocked address from DHCP – in the worst case a company device – its new IPv4 connections are blocked as well and Aluco does not report it. The runner logs an error at every start while such blocks exist.
- To resolve them, set `ALUCO_FIREWALL_WRITE=true` and release the devices in Aluco. Do not remove the entries in OPNsense by hand: Aluco would keep the block on record (see *The alias belongs to Aluco* below).

### End existing connections

Aluco does not end connections that exist when you disconnect a device. To do so in OPNsense:

1. Make sure that [both rules](#setup-in-opnsense) are active, then disconnect the device in Aluco. Without the second rule, deleting is not reliable: a connection in which the other side also sends on its own, such as a VPN or a video call, can come back at once.
2. Open *Firewall → Diagnostics → States* and search for the **complete** IP address of the device. Wait until the list shows only entries with this address (under Source, Nat or Destination); it can take some seconds.
3. Press the bin icon **in the row** of an entry and confirm. Repeat this for every entry with the state `ESTABLISHED` and every `udp` entry. A connection usually has two entries, delete both. **Use only this icon:** other buttons on the page can also end connections of other devices.
4. Search again and check whether something is left. Entries with `FIN_WAIT_2` or `TIME_WAIT` are connections that have already ended, and `CLOSED:SYN_SENT` can be refused attempts from outside. They are harmless and disappear on their own.

For IPv6, do the same with each IPv6 address of the device. This does not last: IPv6 is not blocked, so the device can open new connections at once.

## Behavior

- **Record first, then firewall, then status:** Aluco records the block before it adds the address to the alias, so that an interrupted disconnect leaves a trace. If a later step fails, Aluco takes its own entry back and the incident stays unchanged. If that is not possible either (firewall unreachable, process ended), the device page says "Disconnect not completed"; a later run removes the entry if Aluco set it, deletes the record and reports it (only with `ALUCO_FIREWALL_WRITE=true`; if that fails, it tries again after another 5 minutes). The record also stays if adding the entry failed and the address is not blocked yet – missing from the alias, or only saved in its configuration, in which case Aluco removes it there at once – because the firewall may still be working on it (e.g. after a timeout); only a refused login (HTTP 401/403) rules that out. The cleanup is done by a run at least 1 minute later if adding or removing the entry failed, and at least 5 minutes later if the process ended or the database was busy; until then, the device can be neither disconnected again nor released. If releasing such an unfinished record fails, you can try again 1 minute after the failed attempt ended. An entry that was in the alias before stays, and Aluco says so.
- **One change at a time:** the dashboard and the runner take turns when they change the alias. They use the lock file `firewall.lock` in the data folder; it stays there and is empty, and if a process ends, its lock is released. Disconnect and Release wait up to 30 seconds for another change. If it takes longer, Aluco says so and changes nothing; try again shortly. The runner waits up to 30 seconds as well; once it did not get its turn, it does not wait again in this run, shows the blocks it could not check as an error, and checks them on the next run. If Aluco says that it cannot lock the file, Release does not work either: check that `firewall.lock` belongs to the same user as the database (10001 in the Docker installation). If a request times out, OPNsense may still be working on it while Aluco makes the next change; check the alias afterwards (see [Known limit](#known-limit-late-entries-after-a-timeout)). Changes that you make in OPNsense are not covered either, so do not edit aliases while Aluco disconnects or releases a device.
- **Address changes during a disconnect:** the inventory can change while Aluco talks to the firewall. Aluco checks right before and right after adding the entry that the device still holds this address, and takes the entry back if not. The other device can be offline for the few seconds in between. A change that the inventory does not show yet is only noticed by a later run, which then releases the address (see *IP change*).
- **One block per device and address:** a device that is already disconnected with another address must be released before it can be disconnected again. The same applies to an address for which a block of another device is still recorded. **Release** reports success only after the address is gone from the alias.
- **Protected list and company devices** are never disconnected – the button is disabled there, and the server checks it as well.
- **Only classified devices with a confirmed address** are disconnected: the device must be `known`, `iot` or `guest`, online and seen within the last 2 hours, and the inventory must name it as the holder of the address. Aluco also refuses when a protected or company device has the same hostname or held this address last – it could be the same computer on another network adapter.
- **The alias belongs to Aluco:** do not add or remove entries in `aluco_quarantine` by hand. Aluco records for each block whether it set the entry itself (`aluco`) or whether the address was already in the alias (`preexisting`). Blocks from before Aluco 0.9 count as `legacy`, origin unknown. Only an entry Aluco set itself may later be removed by Aluco on its own.
- **IP change (DHCP)** (only with `ALUCO_FIREWALL_WRITE=true`): If a disconnected device gets a new IP, Aluco moves the block on the next run – only for a block Aluco set itself and only if the device could be disconnected on its new address right now (confirmed address, no conflict with a protected device). Otherwise Aluco reports a conflict and changes nothing in the firewall. During the move, both addresses are on record. If the old one cannot be removed, Aluco reports it, shows it on the device page and tries again on each run before the block moves again; **Release** removes both. If adding the new address failed and it may still take effect (e.g. after a timeout), both addresses stay on record as well. **Release** is then refused until 1 minute after the failed move ended, and says so instead of reporting success; no run is needed in between. The first run after that minute removes the new address and checks the block as usual. Aluco normally tries the move again on the first run at least 4 minutes after the failure; it can be earlier if a run takes place while a **Release** of this device is failing. Until then the old address stays blocked, and the device can open new connections with its new one. If the process ends during a move, the wait is 5 minutes from its start. After such a failure, "Disconnected since" on the device page shows roughly the time of the failed move, not of the original disconnect. If the new address was already in the alias, that entry keeps its foreign origin. Better: a static DHCP mapping in OPNsense.
- **Blocked address taken over by another device** (only with `ALUCO_FIREWALL_WRITE=true`): a block applies to an address. If another device now holds it, Aluco removes a block it set itself from the alias, checks that the entry is gone and reports it; it does not block the old device again on its own. A block of unknown origin (`legacy`, `preexisting`) is left untouched and reported as a conflict until you release it in Aluco. If the new holder is a protected or company device, the push alert has high priority. If removing the entry fails, Aluco says so and tries again on the next run.
- **Excluded networks** (`ALUCO_EXCLUDE_NETS`; the check of existing blocks only with `ALUCO_FIREWALL_WRITE=true`): Aluco does not disconnect devices there, and no block follows a device into such a network. For a block that already exists there (the network was excluded later), the inventory no longer says who holds the address. Aluco therefore looks at the dropped sightings, but only for the blocked address and only in memory. If another device is online with it and the disconnected one is not, Aluco lifts a block it set itself and reports it with high priority; an entry of unclear origin stays and is reported as a conflict, once, until you release it or the disconnected device alone is online with the address again. As long as the disconnected device is not online in a normal network, the block stays in all other cases – the disconnected device is still there, both are, nobody is, or the source does not say who is online – and Aluco reports once that the block is in an excluded network. These messages do not name the other device. If one of two sources fails, the other one is enough as proof. If the disconnected device is online in a normal network and no other device alone holds the old address, the block follows as usual. This also applies if the device is online in both networks at the same time: only its address in the normal network is blocked then, and it is **no longer blocked in the excluded network**. A device that changes its MAC address counts as another device. **Release** always works.
- **Check against the firewall** (only with `ALUCO_FIREWALL_WRITE=true`): every run compares Aluco's blocks with the alias. If a blocked IP is no longer in the alias (e.g. removed by hand in OPNsense), Aluco reports it once – timeline entry and a push without device name – and does **not** block again on its own, not even after a later IP change. Release the device in Aluco. To disconnect it again after that, mark the incident as resolved, reopen it and choose **Disconnect**.
- **Saved, but not effective** (only with `ALUCO_FIREWALL_WRITE=true`): if an address is still saved in the alias but no longer effectively blocked, Aluco does not treat it as removed by hand. If Aluco set the entry itself, the next run removes it and adds it again, once, after the same checks as for a disconnect (the device still holds the address, is online, not protected and not in an excluded network). This appears in the timeline of the device, without a push. If the checks do not allow it, Aluco changes nothing, reports the missing block and adds it on a later run once they do. If adding it fails or does not help, or if the checks stop allowing it after the old entry was removed, Aluco reports it and does not try again; release the device then. The same applies if the block is lost again before a run at least 5 minutes later has seen it in effect. Until the next run, the device can open new connections.
- **Protection and blocks:** a disconnected device cannot be put on the protection list or marked as company device (dashboard and CLI refuse: "release first"; the dashboard then saves nothing from the form). Devices that are already both (from older versions) are reported, and their block is not moved to a new IP.
- **Duplicate entries:** When an IP is added again, OPNsense may store it twice in the configuration, but removes only one entry when deleting. Aluco therefore only adds an IP that is not blocked yet, and when releasing it keeps deleting until the IP is also gone from the saved configuration – otherwise the device would be blocked again after the next firewall reload.
- **TLS:** Aluco aborts before sending credentials if the certificate does not match the fingerprint.
- If the ARP table is the only device source (without NetAlertX), a block follows its device to a new address only after the old entry has left the ARP table. OPNsense keeps it for **up to 20 minutes**; the time until the next run comes on top. Until then the device is online with the new address.
- The API key is used by the runner (ARP; with `ALUCO_FIREWALL_WRITE=true` also checking the blocks) and the dashboard (disconnect/release, only with `ALUCO_FIREWALL_WRITE=true`) – with the privileges above it can only set entries in alias tables, read aliases and read the ARP table; it cannot create rules or aliases. OPNsense does not allow restricting it to the one alias: the privilege applies to the entries of all alias tables.

## Known limit: late entries after a timeout

If OPNsense does not answer in time, Aluco cannot tell whether an entry will still take effect. The waiting times above cover the usual case, not every case: an address can still end up blocked without a record in Aluco if the entry takes effect more than 1 minute after the timeout, or if several attempts for the same address time out. New IPv4 connections of the device are then blocked although Aluco does not show it as disconnected. The same can happen to an address that was just released or taken back.

After timeouts, wait a few minutes and compare the alias with the devices shown as disconnected, as described in the next section.

## Entries left behind by older versions

In versions up to 0.11.0, a failed or repeated disconnect could leave an address in the alias that Aluco has no record of. Aluco cannot tell such an entry from one that somebody else added, so it does not remove it. Check once after the update: compare the content of `aluco_quarantine` (*Firewall → Diagnostics → Aliases*) with the devices shown as disconnected in Aluco. An address in the alias that belongs to none of them and that you did not add yourself can be removed there by hand.

## What the tests cover

The automated tests run against a simulated firewall alias, not against OPNsense, and send no packets. They check which addresses Aluco adds to or removes from the alias and when it refuses.

In addition, Aluco 0.12.0 was tested against a real **OPNsense 26.7 in a virtual machine**, with one test device and one other device on the LAN.

**Setup in the web interface:** the steps above – aliases, both rules, moving the first one, **Apply**, user and API key – were carried out once in a browser (automated), starting with the default rules, and so was the change of an existing setup (while no device was disconnected). After that, new connections were measured on each path, with the block set and released by Aluco:

| New connection | First rule only | Both rules |
|---|---|---|
| from the device, IPv4 | blocked | blocked |
| from outside through a port forwarding, IPv4 | **open** | blocked |
| from the device, IPv6 | open | open |
| from outside with a rule that allows it, IPv6 | open | open |

With an IPv6 address added directly to the loaded alias table for the test, both rules blocked IPv6 as well. The other device was not affected, and after the release everything worked again. "Test the rule" was carried out with a local test server instead of the real example.com, and "from outside" was a test computer on the WAN side.

**Behavior of Disconnect and Release**, tested once with the first rule only, created through the API (deleting states: with and without the second rule):

- **Disconnect:** new IPv4 connections (TCP and UDP) were blocked; the other device was not affected. Existing connections continued, also after the firewall rules were reloaded, and IPv6 stayed open.
- **Deleting states:** without the second rule, a UDP stream in which both sides send on their own came back after its states had been deleted, even after repeated attempts; with both rules, deleting them once was enough. This was observed through the API, with a UDP test program instead of a real VPN or video call. In the web interface, the steps under [End existing connections](#end-existing-connections) were carried out once (automated) with both rules: a download, an open TCP connection and a UDP stream of the disconnected device over IPv4 ended when their entries were deleted. Over IPv6, the TCP connections ended, but the UDP stream came back at once. The other device had no interruption.
- **Release:** new connections worked again after about a second, and the alias was empty.
- **Reload and restart:** a block survived a reload of the rules and a restart of OPNsense; the restart also ended the existing connections. A released address did not come back after either.
- **Address change:** the block followed the device once the old entry had left the ARP table (the test removed it by hand instead of waiting 20 minutes).
- **Late or missing answers from OPNsense:** Aluco cleaned up its entry at once or in a later run. The limit described above did not occur, but the test does not rule it out.
- **Privileges:** the ones listed above are enough, and a key with only *Diagnostics: ARP Table* works for read-only use.

**Not tested:** floating, group or additional LAN rules together with the block, an Aluco server on a different network than the device, devices on other internal networks, VPN users and DHCP together with the second rule, real firewall hardware, other versions (including the later 26.7.11), Wi-Fi, VLANs, NetAlertX as a second device source, Aluco in Docker against a real OPNsense, and existing connections over a longer time (observed for 39 seconds). Check it once with your own device behind your firewall before relying on it.
