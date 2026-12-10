# Raspberry Pi 5 – setup

As of: 2026-12-02 · Goal: Aluco running on a fresh Raspberry Pi 5 in one evening.

The general setup is in [stage-0.md](stage-0.md); this page covers what is specific to the Pi and the install script that automates stage 0.

## Hardware

| Part | Recommendation | Why |
|---|---|---|
| Board | **Raspberry Pi 5, 4 GB** (2 GB minimum) | The whole stack uses about 470 MB RAM (measured: AdGuard Home ~140 MB, NetAlertX ~200 MB, Aluco ~100 MB, Caddy ~30 MB). 4 GB leaves room for updates, image builds and later extensions. 8 GB only if the AI should run locally with Ollama – and even then it is slow on a Pi. |
| Storage | **NVMe SSD** (128–256 GB) on the official **M.2 HAT+** or a similar NVMe board | SD cards wear out under constant writes (DNS log, databases). NVMe needs PCIe – only the Pi 5 has it. |
| Power | Official **27 W USB-C** power supply | Weaker supplies limit USB/PCIe power. |
| Cooling | **Active Cooler** | Runs 24/7. |
| Case | One that fits the NVMe board | |
| Network | **Ethernet cable** to the router | DNS for the whole household should not depend on Wi-Fi. |

CI builds and runs the full stack on arm64 for every change, so the Pi runs the same images as any other server.

## 1. Operating system on the NVMe

1. Install the SSD with the M.2 HAT+.
2. Write **Raspberry Pi OS Lite (64-bit)** with the Raspberry Pi Imager – either directly to the SSD via a USB-NVMe adapter, or first to an SD card, boot it and write to the SSD from the Pi (Imager is available there too).
3. In the Imager settings:
   - hostname, e.g. `aluco`
   - user with a strong password
   - **SSH with public-key authentication only** (paste your public key)
   - time zone and keyboard layout
   - no Wi-Fi (cable)
4. Remove the SD card and boot. The Pi 5 firmware boots from NVMe when no SD card is inserted. If it does not: `sudo rpi-eeprom-config --edit` and set `BOOT_ORDER=0xf416` (NVMe first), or update the bootloader with `sudo rpi-eeprom-update -a`.

Check: `findmnt /` shows `/dev/nvme0n1p2`.

## 2. Base system

```sh
ssh <user>@aluco.local
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y git unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades     # security updates automatically
```

Docker Engine with Compose plugin – read the script before running it:

```sh
curl -fsSL https://get.docker.com -o get-docker.sh
less get-docker.sh
sudo sh get-docker.sh
sudo usermod -aG docker "$USER"                     # then log out and in again
```

Raspberry Pi OS does not occupy port 53, unlike Ubuntu (see [stage-0.md](stage-0.md)).

## 3. Aluco

```sh
git clone https://github.com/rene404/aluco.git && cd aluco
git checkout "$(git describe --tags --abbrev=0 origin/main)"   # latest release
scripts/install.sh            # or: scripts/install.sh --https
```

The script:

1. checks the prerequisites (64-bit, Docker access, RAM, free space, port 53, boot from SD card),
2. creates `.env` from the template (mode 600) with the system time zone – existing values are kept,
3. starts AdGuard Home and NetAlertX, sets up AdGuard (asks for a new password) and takes over the NetAlertX API token,
4. asks for the dashboard password,
5. builds and starts Aluco and the dashboard (a few minutes on the Pi),
6. makes sure Docker starts at boot (the containers restart on their own).

It also writes the NetAlertX API token into NetAlertX's `app.conf`. Without that, NetAlertX creates a new token at every start, and Aluco loses access after a reboot or update. Running the script again on an existing installation fixes this.

It can be run again at any time, e.g. after an interrupted setup. With `--https` it also sets up Caddy with a local certificate authority – then install the root certificate on your devices as described in [https.md](https.md).

Without prompts (e.g. for automation): set `ALUCO_ADGUARD_PASSWORD` and `ALUCO_DASHBOARD_PASSWORD`, optionally `ALUCO_LANGUAGE` (`de`/`en`).

## 4. Network

Aluco only sees DNS queries once the devices use it as their DNS server.

1. **Fixed IP** for the Pi: DHCP reservation in the router that hands out addresses.
2. **DNS server** in that router's DHCP settings: the Pi's IP. Devices take it over when they renew their lease (or reconnect).
3. With a mesh Wi-Fi system in **access point mode**, the router in front of it (ISP router or OPNsense) does DHCP – set it there.
4. NetAlertX: set `SCAN_SUBNETS` to your network (`ip -4 addr` shows it), e.g. `192.0.2.0/24 --interface=eth0`, and enable its password.

Rollback: set the router's DNS back to automatic – everything works as before, see [stage-0.md](stage-0.md).

## 5. Afterwards

- Mark company devices in the dashboard as `company`, put the Pi and the router on the protected list.
- Alerts: `NTFY_URL` in `.env`, then `docker compose up -d`.
- Backups: [operations.md](operations.md) – the Pi's SSD is a single copy.
- Updates: `scripts/update.sh`.
- Laptop agent: [laptop-agent.md](laptop-agent.md).

## Moving from a test installation (e.g. the Mac)

**Start fresh on the Pi** instead of restoring a backup from a test machine:

- Aluco learns silently only while it knows no devices. With the test database, the first run on the Pi would not be a learning run – every real device in the home network would become a "new device" incident.
- A test machine does not see the real home network (NetAlertX in Docker Desktop cannot scan the LAN), so there is little worth keeping.

Take over by hand from the old `.env`: AI settings (`ALUCO_AI_*`, API key), `NTFY_URL`/`NTFY_TOKEN`, allow lists (`ALUCO_AGENT_PORT_ALLOW`, `ALUCO_AGENT_UPLOAD_ALLOW`, `ALUCO_NRD_ALLOW`), `ALUCO_LANGUAGE`, `ALUCO_UI_ACCENT`. Then `docker compose up -d`.

Laptop agents: create a new agent on the Pi (`docker compose exec aluco python -m aluco agent add <MAC>`) and re-run `sudo agent/install.sh <new address> <token>` on the laptop.

A backup **from one real server to another** (new SSD, new Pi) is different – that is a full restore, see [operations.md](operations.md#on-a-new-server-new-ssd-new-pi).

## Open decisions

- **DHCP:** ISP router or OPNsense (once the firewall exists, OPNsense; DNS setting moves with it).
- **Access:** SSH from the Mac, or only this guide for local use.
