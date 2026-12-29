# Operations: backup, restore, update

As of: 2026-12-29

## Backup – `scripts/backup.sh`

```sh
scripts/backup.sh                 # to ./backups, the last 7 are kept
ALUCO_BACKUP_KEEP=14 scripts/backup.sh /mnt/usb/aluco
```

- Runs **while in operation** – no DNS outage. The Aluco database is copied consistently with the SQLite online backup (works with any Aluco version, including before an update).
- Contains `data/` (Aluco, AdGuard, NetAlertX, Caddy certificates), `.env` and `compose.override.yaml` if present. The downloaded lists (threat lists and newly registered domains) are left out; Aluco downloads them again after a restore, which needs internet access.
- Runs as a **normal user with Docker access** (no sudo): the data belongs to different users (AdGuard root, NetAlertX 20211, Aluco and Caddy 10001), so packing runs as root in a short-lived container from the `aluco:local` image without network. The archive itself belongs to you.
- **Without the Aluco database there is no backup**, because it could not be restored: the script checks the finished archive, and otherwise reports an error and deletes it. If there is no database in the data folder and Aluco is not running, it ends with exit code 3 and names the folder. Check whether the drive is mounted and `ALUCO_DATA_DIR` is right. `scripts/update.sh` then stops as well, before it changes anything. Only if Aluco has never run here, for example because the installed version does not start: `ALUCO_UPDATE_WITHOUT_BACKUP=1 scripts/update.sh`.
- The data folder must not be a symbolic link; enter its target as `ALUCO_DATA_DIR`.
- Only one backup or restore runs at a time. A second one waits for up to 10 minutes.
- Archives are readable by the owner only (`600`). They contain **passwords, tokens and the private key of the HTTPS certificate authority** – store them off-site only encrypted.

Daily and automatic (crontab of the user who is allowed to use Docker):

```cron
30 3 * * *  cd /opt/aluco && scripts/backup.sh >/dev/null 2>>backups/backup.log
```

## Restore – `scripts/restore.sh`

```sh
scripts/restore.sh backups/aluco-20261119-033000.tar.gz
scripts/restore.sh --yes <archive>      # without confirmation
```

Asks for confirmation, then unpacks the archive next to the data folder and checks it **while the services are still running**: archive complete, Aluco database present and intact, `.env` valid, enough space. Only then it stops the services, renames the current state to `data.vor-restore-<time>-<number>` (and keeps a copy of `.env` and `compose.override.yaml` likewise), puts the checked data in its place, and restarts – with HTTPS if the archive contains Caddy data. Unpacking runs as root in a container, so file owners are kept and no `sudo`/`chown` is needed. Archives with absolute paths or `..`, or with a link in place of the database, are rejected.

**Restore only archives you made yourself.** An archive contains `.env` and possibly `compose.override.yaml`, which decide what Docker starts on this server and with which rights.

- **If it fails before the services are stopped**, nothing has changed. If it fails or is interrupted later, it says where the previous data is and how to start the services again. It does not go back by itself once the data is replaced.
- **Data folder:** the `ALUCO_DATA_DIR` from the restored `.env` applies. It must start with `/`, `./` or `../`, without quotes, `$` or a comment behind it; spaces are fine. If you set it as an environment variable instead, set it for later `docker compose` calls as well. The folder itself must not be a mounted drive, because it is renamed; use a folder on it.
- `data.vor-restore-…` and `.env.vor-restore-…` contain passwords and tokens. Delete them when you no longer need them (`sudo rm -r`).
- **Archives from 0.13.0 and earlier** can be restored as well, including those made while `aluco` was stopped.

### On a new server (new SSD, new Pi)

The backup contains everything: settings (`.env`), AdGuard login and settings, NetAlertX with its API token, the Aluco database with devices, incidents, history and laptop agents. Agents keep their tokens – only their server address may change.

1. Set up the OS and Docker as in [raspberry-pi.md](raspberry-pi.md) (steps 1–2), clone the repo and check out the **same or a newer** version.
2. Copy the archive over, e.g. `scp backups/aluco-….tar.gz aluco.local:`.
3. `scripts/restore.sh <archive>` – it builds the Aluco image if needed and starts everything.
4. If the server's IP changed: update the DNS setting in the router and `ALUCO_HTTPS_SITES`, and re-run `agent/install.sh` on each laptop with the new address.

CI tests exactly this on arm64 for every change: install, back up, wipe everything, restore, check.

## Update – `scripts/update.sh`

```sh
scripts/update.sh           # latest state of main
scripts/update.sh v0.2.0    # specific version
```

Procedure: **backup → `git` to the new state → pull/build images → restart → dashboard health check**. Aborts if the repo has local changes. If HTTPS (Caddy) is running, it stays active. If a step fails after the switch to the new state, the script says what state the system is in and how to go on.

The script checks only the dashboard. It does not notice if the `aluco` service keeps restarting, for example because of an invalid value in `.env`, so check once more with `docker compose ps`.

If the script stops with "pull access denied" (a bug in versions up to 0.11.0), the old version keeps running; run `scripts/update.sh` again.

### Going back to the previous version

An older version refuses a database that a newer one has already converted, and `scripts/restore.sh` restores the data but does not change the version. So you need both, in this order (example: from 0.12.0 back to 0.11.0):

1. If you connected OPNsense: release all disconnected devices in the dashboard. In 0.12.0 this needs `ALUCO_FIREWALL_WRITE=true` in `.env`, followed by `docker compose up -d aluco aluco-web`. Then check that the quarantine alias in OPNsense contains only entries you added yourself. If the dashboard is not reachable, remove the entries Aluco set there by hand, also under *Firewall → Aliases*.
2. Switch the version, build it, and restore the backup made **before** the update:
   ```sh
   git checkout v0.11.0
   docker compose build aluco
   scripts/restore.sh backups/aluco-<time before the update>.tar.gz
   ```
   Up to 0.13.0, `scripts/restore.sh` does not work if `ALUCO_DATA_DIR` is an absolute path or ends with `/`, and Aluco cannot write to its database if `aluco` was not running during the backup. In these cases, copy the current scripts before `git checkout` (`cp -r scripts scripts-new`) and use `scripts-new/restore.sh` instead.
3. Check with `docker compose ps` that `aluco` and `aluco-web` are running and do not restart.
4. Devices that were disconnected when the backup was made are shown as disconnected again, although they are no longer blocked. Release them once more.

Everything Aluco stored after the backup is missing afterwards, and `.env` is the one from the backup. The newer state stays in `data.vor-restore-…` and `.env.vor-restore-…`.

### Before updating from 0.11.0 or earlier

From 0.12.0 on, Aluco writes to the firewall only with `ALUCO_FIREWALL_WRITE=true`, and the default is off. Blocks that exist at the time of the update then stay in the firewall and are no longer checked. If you never connected OPNsense (`OPNSENSE_*`), skip this section.

**Do this before the update**, while the old version can still release devices:

1. Open each disconnected device in the dashboard (the device list marks them as "Disconnected – no internet") and choose **Release**. Reload the page: it must no longer say that the device is disconnected. Older versions do not show a message if the release failed.
2. Check the quarantine alias in OPNsense (*Firewall → Diagnostics → Aliases*). It should contain only entries you added yourself. Older versions could leave an address behind after a failed or repeated disconnect. If no device is shown as disconnected with such an address, remove the entry in OPNsense, also under *Firewall → Aliases*: it may be stored there twice.
3. Update.

If you have already updated: set `ALUCO_FIREWALL_WRITE=true` in `.env`, run `docker compose up -d aluco aluco-web`, release the devices, and check the alias in the same way. Removing the `OPNSENSE_*` settings does not lift a block, neither before nor after the update.

## Disk space

On every run, Aluco checks the free space on the disk holding the data. Below **1 GB or 5 %**, a warning appears under data sources in the dashboard and in the timeline ("Disk space low"). Remedies: delete old backups, shorten retention (`ALUCO_RETENTION_DAYS`), `docker image prune`.
