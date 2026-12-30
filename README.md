<h1><img src="docs/icone.png" width="32" height="32" alt=""> Voisin Malin</h1>

**Know your network. See every device, every connection, and where the problem is.**

[![Tests](https://github.com/Mo3Tech/voisin-malin/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Mo3Tech/voisin-malin/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/Mo3Tech/voisin-malin)](https://github.com/Mo3Tech/voisin-malin/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Voisin Malin is a free, open source network sniffer for Windows. It lists the devices on your network, shows the traffic of your PC live, names the program behind each connection, and tells you in plain language what looks wrong and how to fix it.

One file. No installation, no account, no ads. Your data stays on your PC.

### [Download voisin-malin.exe](https://github.com/Mo3Tech/voisin-malin/releases/latest/download/voisin-malin.exe)

![The Network section: one window per address, lit blue when the device is known, red when it needs a look](docs/reseau.jpg)

<sub>Screenshots taken in demo mode, on a fictional network. *Voisin malin* is French for "clever neighbour".</sub>

## Features

| Section | What you get |
|---|---|
| **Network** | Every device found, with its name, IP and MAC addresses, manufacturer and first appearance. An alert for each new device. A test of 37 well-known ports in one click. |
| **Traffic** | Packets sent and received, live. Filters by address, port and protocol. Opens pcap and pcapng files, saves to pcap. |
| **Conversations** | Who talks to whom, and which program on your PC is behind each connection. |
| **Alerts** | Risky ports, a gateway that changes identity, passwords sent in clear text. Each alert gives its severity and the fix. |
| **Health** | When the Internet goes down, where the fault is: your PC, the router, DNS or the provider. |

![The Traffic section: throughput, protocols, top talkers and packets](docs/trafic.jpg)

![The Alerts section: each problem with its fix beside it](docs/alertes.jpg)

The dark theme follows your Windows setting, and the transparency of the panels adjusts from 40 to 60%.

![The dark theme](docs/sombre.jpg)

## Get started

1. **Download** [`voisin-malin.exe`](https://github.com/Mo3Tech/voisin-malin/releases/latest/download/voisin-malin.exe). You don't need Python.
2. **Double-click it**, then answer **Yes** when Windows asks for administrator rights. Capture needs them.
3. **Confirm** that you have the right to analyse this network, then select **Scan the network**.

> [!NOTE]
> The file is not signed, so Windows may show "Windows protected your PC". Run `Get-FileHash voisin-malin.exe` in PowerShell and compare the result with the hash in the release. If they match, choose **More info**, then **Run anyway**.

> [!WARNING]
> Only analyse a network that you own, or with its owner's written permission. This includes the networks of your employer and your clients.

To look around first on a fictional network, run `.\voisin-malin.exe --demo`.

## Filters

```
dns
ip == 192.168.1.20 and port == 443
not (arp or mdns)
host contains example
```

## Security and privacy

- **Read-only.** Voisin Malin attacks nothing, guesses no passwords and changes nothing on your devices.
- **Your consent first.** At first launch, it asks you to confirm that you have the right to analyse the network.
- **Your data stays on your PC.** The device list is kept in `%LOCALAPPDATA%\VoisinMalin`. Packets stay in memory and disappear when you close the app, unless you save them. A pcap file can contain personal information.
- **Internet only when you ask.** Starting **Health** monitoring contacts 1.1.1.1 or 8.8.8.8, and the `--public-ip` option contacts api.ipify.org. To find device names, a scan looks up their local addresses with your usual DNS server.
- **Firewall.** Windows Firewall hides received packets. Voisin Malin offers to add an exception for its own file only, then removes it when capture stops. After a crash, it removes it at the next launch. When run from source, the exception applies to Python.
- **Local interface.** It opens in a Microsoft Edge window, listens only on your computer and requires a secret token.

## Good to know

- **A PC can't see the whole network.** On a switch or on Wi-Fi, it sees its own traffic and the messages sent to everyone, not the exchanges between other devices. To see everything, you need a mirror port on the switch.
- **Without Npcap, capture on Windows shows IPv4 only.** Voisin Malin works without it. If Npcap is already installed, the app uses it to see ARP and IPv6 too.
- **Encrypted content stays encrypted.** You see which site a program talks to, not what it says.
- **The manufacturer is sometimes missing.** Recent phones use a random MAC address, which reveals nothing.
- **Wireshark decodes far more protocols.** For in-depth analysis, save as pcap and open the file in Wireshark.
- **No alert is not a guarantee.** Voisin Malin can't detect everything.

## Tested on Windows

Before each release, every feature below is tested automatically in `voisin-malin.exe` itself, on Windows Server 2022 and 2025, on a small isolated network created for the test. The test is public: [essai_windows.py](tests/essai_windows.py).

| Feature | Tested | Result | Known limit |
|---|---|---|---|
| Devices: name, IP, MAC, manufacturer, first appearance | Yes | Passed | The name checked is the PC's own. A device that doesn't announce its name stays "Unnamed". |
| Alert for a new device | Yes | Passed | The first scan is the reference: everything in it is treated as known. |
| Capture of packets sent and received | Yes | Passed | Without Npcap: IPv4 only, and a firewall exception to accept. |
| Filters by IP, port and protocol | Yes | Passed | |
| Export to pcap and reading it back | Yes | Passed | The last 50,000 packets at most. |
| Program behind each connection | Yes | Passed from 0.3 seconds | A near-instant connection can stay "unknown". |
| Outage of the PC, router, DNS or provider | Yes, all four | Passed | If your router ignores the tests, the app says it can't decide between the router and the provider. |
| Risky ports, with severity and fix | Yes | Passed | 37 well-known ports, not all 65,535. |
| Fake gateway, with severity and fix | Yes | Passed | A fake gateway already in place at launch can go unnoticed. |
| Double-click, window, closing, demo mode | Yes | Passed | |
| Clear message without administrator rights | Yes | Passed | The real click on the Windows permission prompt can't be automated. |
| Capture with Npcap (ARP and IPv6) | **Not yet** | | Npcap is not installed on the test machines. |
| A desktop PC with Windows 10 or 11 | **Not yet** | | The test machines run Windows Server. |

The code's own tests also run on Windows, Linux and macOS, with Python 3.9 and 3.13, and a real capture is made on each system.

Something doesn't work on your PC? [Open an issue](https://github.com/Mo3Tech/voisin-malin/issues) with your Windows version. Leave out names, addresses and capture files.

## Command line

```
voisin-malin.exe scan                                  list the devices
voisin-malin.exe scan --json --output devices.json
voisin-malin.exe capture --filter "dns" --write day.pcap --rotate 100 --keep 10
voisin-malin.exe read day.pcap --filter "tls"
```

`scan` and `capture` ask for your consent the first time. In a script, add `--authorized` to confirm that you have the right to analyse the network.

## Run from source

You need Python 3.9 or later, and no libraries. On Linux and macOS, add `sudo` for capture.

```
python -m voisin --demo                    open the demo
python -m unittest discover -s tests       run the tests
python build.py                            create dist/voisin-malin.pyz
python build_exe.py                        create dist/voisin-malin.exe, on Windows with PyInstaller
```

## Licence

[MIT](LICENSE). The code was written for this project, from public standards.

Two items come from elsewhere: the manufacturer list comes from the IEEE public registry, and `voisin-malin.exe` includes Python and the PyInstaller bootloader, each under its own open source licence.
