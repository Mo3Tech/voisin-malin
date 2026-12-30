**The first official release of Voisin Malin, the free, open source network sniffer for Windows.**

See every device on your network, watch the traffic of your PC live, find the program behind each connection, and learn where an outage comes from.

### Download

Get `voisin-malin.exe` below and double-click it. It needs no installation and no Python.

### What's new

- **The app is now in English**: the interface, alerts, reports and command line.
- **A redesigned interface**, with rounded glass panels, a side menu and a dark theme.
- **A clearer network map**, with one window per address, and a filter for the devices to check.
- **Alerts with the fix beside each problem.**
- **A view of the path to the Internet** that shows which part stopped responding.

### Fixed

- Joining another network no longer reports all its devices as new. Each network keeps its own list of known devices.
- The site name is found more often, even when a secure connection opens in two packets.
- Monitoring keeps running when a network adapter disappears, and restarts at once when you ask.
- A packet with an impossible date no longer prevents saving to pcap.

### If you used version 0.2.0

Your device list is kept. In scripts, `--autorise` still works and is now called `--authorized`. The names in the `scan --json` output are now in English, such as `devices` instead of `appareils`.

### Check your download

SHA-256 hash of `voisin-malin.exe`:

```
@@EMPREINTE@@
```

In PowerShell: `Get-FileHash voisin-malin.exe`

The file is not signed, so Windows may show "Windows protected your PC". If the hash matches, choose **More info**, then **Run anyway**.

### Tested

This exact file passed the automated tests of every feature on Windows Server 2022. On Windows 11 (ARM edition, through emulation), its window, capture, filters, programs and health checks passed too. A build of the same code passed every test on Windows Server 2025. It has not yet been tested on Windows 10, on an ordinary Intel or AMD PC with Windows 11, or with Npcap.

Only analyse a network that you own, or with its owner's written permission.
