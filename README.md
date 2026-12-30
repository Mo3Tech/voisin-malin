<div align="center">

<img src="docs/icon.png" width="96" height="96" alt="">

# Voisin Malin

**Know your network. See every device, every connection, and where the problem is.**

A free, open source network sniffer for Windows, explained in plain language.

[![Tests](https://github.com/Mo3Tech/voisin-malin/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Mo3Tech/voisin-malin/actions/workflows/tests.yml)
[![Latest release](https://img.shields.io/github/v/release/Mo3Tech/voisin-malin?label=release&color=1746d1)](https://github.com/Mo3Tech/voisin-malin/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-1746d1)](LICENSE)

<a href="https://github.com/Mo3Tech/voisin-malin/releases/latest/download/voisin-malin.exe"><img src="docs/download.png" width="280" alt="Download for Windows"></a>

One file. No installation, no account, no ads.

[Features](#features) · [Get started](#get-started) · [How it works](#how-it-works) · [Privacy](#privacy-and-security) · [Tests](#tested-on-windows) · [FAQ](#faq)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/network-dark.webp">
  <img src="docs/network-light.webp" alt="The Network section. Each address is a window: blue for a known device, red for one to check. A camera is selected, with its open Telnet port and the fix.">
</picture>

<sub>Screenshots taken in demo mode, on a fictional network. <em>Voisin malin</em> is French for “clever neighbour”.</sub>

</div>

## What it answers

| You wonder | Voisin Malin shows |
|---|---|
| **Who is on my network?** | Every device it finds, with its name, manufacturer, addresses and first appearance. It alerts you when a new one shows up. |
| **What is my PC sending, and to whom?** | Each packet and conversation live, with the site and the program behind it. |
| **Is something risky?** | Open ports, passwords sent in clear text, a gateway that changes identity. Each alert comes with its fix. |
| **Why is the Internet down?** | Which link broke: your PC, the router, DNS or the provider. |

## Features

### See who is there

The map in the picture above has one window per address. Blue is known, red deserves a look. Select a device to name it, mark it as known or test 37 well-known ports. Export the list to CSV, or create a report.

### Find the program behind a connection

Search by site, address or program. Select a conversation to open its packets.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/conversations-dark.webp">
  <img src="docs/conversations-light.webp" alt="The Conversations section: a table with the addresses, site, program, protocol and data sent and received for each connection.">
</picture>

### Watch the traffic live

Throughput, protocols, top talkers and every packet, down to its bytes. Filter by address, port or protocol. Open pcap and pcapng files, and save to pcap for Wireshark.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/traffic-dark.webp">
  <img src="docs/traffic-light.webp" alt="The Traffic section: a throughput chart, then protocols, top talkers and network diagnostics.">
</picture>

### Fix what looks wrong

The problem is on the left and what to do is on the right.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/alerts-dark.webp">
  <img src="docs/alerts-light.webp" alt="The Alerts section: an unencrypted sign-in, an open Telnet port and a port scan, each with the action to take.">
</picture>

### Know whom to call when the Internet is down

Voisin Malin tests the path from your PC to the Internet every 5 seconds, names the part that stopped responding and keeps a list of outages.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/health-dark.webp">
  <img src="docs/health-light.webp" alt="The Health section during an outage: the router responds, the Internet doesn't, so the problem is the provider or the modem.">
</picture>

## Get started

1. **[Download voisin-malin.exe](https://github.com/Mo3Tech/voisin-malin/releases/latest/download/voisin-malin.exe).** You don't need Python.
2. **Double-click it**, then answer **Yes** when Windows asks for administrator rights. Capture needs them.
3. **Confirm** that you have the right to analyse this network, then select **Scan the network**.

Just looking? This opens a fictional network and touches nothing on yours:

```powershell
.\voisin-malin.exe --demo
```

> [!NOTE]
> The file is not signed, so Windows may show "Windows protected your PC". Before you run it, [check that it is the original file](#windows-says-it-protected-my-pc-is-the-file-safe).

> [!WARNING]
> Only analyse a network that you own, or with its owner's written permission. This includes the networks of your employer and your clients.

## Filters

Type a protocol, or compare a field. Combine with `and`, `or`, `not` and parentheses.

| Filter | Shows |
|---|---|
| `dns` | DNS queries and replies |
| `ip == 192.168.1.20 and port == 443` | One device, HTTPS only |
| `ip == 192.168.1.0/24` | A whole address range |
| `host contains example` | Sites whose name contains "example" |
| `not (arp or mdns)` | Everything except network chatter |

## Command line

The same file also works in a terminal and in scripts.

```powershell
.\voisin-malin.exe scan                                  # list the devices
.\voisin-malin.exe scan --json --output devices.json     # the same, for a script
.\voisin-malin.exe capture --filter "dns" --write day.pcap --rotate 100 --keep 10
.\voisin-malin.exe read day.pcap --filter "tls"
```

`scan` and `capture` ask for your consent the first time. In a script, add `--authorized` to confirm that you have the right to analyse the network. `--help` lists every option.

## How it works

```mermaid
flowchart LR
    devices(["Devices on<br>your network"]) -- "ARP and names" --> app
    card(["Your PC's<br>network adapter"]) -- "packets" --> app
    windows(["Windows"]) -- "programs and<br>their connections" --> app
    app["<b>voisin-malin.exe</b><br>decodes, links, checks"] -- "127.0.0.1 only" --> ui["App window"]
    app -- "device list" --> disk[("Your disk")]
```

- **Discovery** asks each address for its MAC address, then looks up its name. Manufacturers come from the IEEE public registry, included in the file.
- **Capture** uses what Windows already provides. If [Npcap](https://npcap.com) is installed, the app uses it to see ARP and IPv6 too.
- **Programs** come from the Windows list of open connections, matched with each conversation.
- **The window** is a local page opened in Microsoft Edge. Only your computer can reach it, with a secret token.

It is written in Python with the standard library alone. There is no third-party package to trust.

## Privacy and security

- **Read-only.** It attacks nothing, guesses no passwords and changes nothing on your devices.
- **Consent first.** It analyses nothing until you confirm that you have the right to.
- **Your data stays on your PC.** The device list is kept in `%LOCALAPPDATA%\VoisinMalin`. Packets stay in memory and disappear when you close the app, unless you save them. A pcap file can contain personal information.
- **No telemetry.** The app contacts the Internet in two cases, both of which you start: **Health** monitoring tests 1.1.1.1 or 8.8.8.8 and looks up example.com, and the `--public-ip` option asks api.ipify.org. To find device names, a scan also asks your usual DNS server.
- **The firewall is put back.** To see received packets, the app offers an exception for its own file, then removes it when capture stops. After a crash, it removes it at the next launch.

## Is it the right tool for you?

| You want to | Use |
|---|---|
| Understand your home or small office network, on Windows, without training | **Voisin Malin** |
| Analyse a protocol in depth | [Wireshark](https://www.wireshark.org), which decodes far more of them. Voisin Malin saves files that it opens. |
| Monitor traffic from a Mac or Linux desktop | [Sniffnet](https://github.com/GyulyVGC/sniffnet) |
| Block a program or a site | [Portmaster](https://github.com/safing/portmaster) or your firewall. Voisin Malin only watches. |

## Tested on Windows

Before each release, every feature marked "Yes" is tested in `voisin-malin.exe` itself, on Windows Server 2022 and 2025, on a small isolated network created for the test. The app window, capture, filters, programs and health checks are also tested on Windows 11 (ARM edition, where the same file runs through emulation).

| Feature | Tested | Result | Known limit |
|---|---|---|---|
| Devices: name, IP, MAC, manufacturer, first appearance | Yes | Passed | The name checked is the PC's own. A device that doesn't announce its name stays "Unnamed". |
| Alert for a new device | Yes | Passed | The first scan of each network is the reference: everything in it is treated as known. |
| Capture of packets sent and received | Yes | Passed | Without Npcap: IPv4 only, and a firewall exception to accept. |
| Filters by IP, port and protocol | Yes | Passed | |
| Save to pcap and read it back | Yes | Passed | The last 50,000 packets at most. |
| Program behind each connection | Yes | Passed from 0.3 seconds | A near-instant connection can stay "unknown". |
| Outage of the PC, router, DNS or provider | Yes, all four | Passed | If your router ignores the tests, the app says that it can't decide between the router and the provider. |
| Risky ports, with severity and fix | Yes | Passed | 37 well-known ports, not all 65,535. |
| Fake gateway, with severity and fix | Yes | Passed | A fake gateway already in place at launch can go unnoticed. |
| Double-click, window, closing, demo mode | Yes | Passed | |
| Clear message without administrator rights | Yes | Passed | The real click on the Windows permission prompt can't be automated. |
| Windows 11: window, capture, filters, programs, pcap, health | Yes | Passed | The other rows are not repeated there. |
| Windows 10, or an ordinary PC with an Intel or AMD processor under Windows 11 | **Not yet** | | [Tell us how it goes](https://github.com/Mo3Tech/voisin-malin/issues/new/choose). |
| Capture with Npcap (ARP and IPv6) | **Not yet** | | Npcap is not installed on the test machines. |

The tests are public: [every feature](tests/essai_windows.py), [the window](tests/essai_exe.ps1), [Windows 11](tests/desktop_test.py) and [the code](tests/test_voisin.py). The code's own tests also run on Linux and macOS, with Python 3.9 and 3.13.

## FAQ

### Windows says it "protected my PC". Is the file safe?

Windows shows this for files without a paid signature. To check that yours is the original, run this in PowerShell and compare the result with the hash on the [release page](https://github.com/Mo3Tech/voisin-malin/releases/latest):

```powershell
Get-FileHash voisin-malin.exe
```

If they match, choose **More info**, then **Run anyway**. You can also [build it yourself](#build-from-source).

### Why don't I see the traffic of my other devices?

On Wi-Fi or behind a switch, a PC receives its own traffic and the messages sent to everyone, not the exchanges between other devices. No software can change that without attacking the network. To see everything, you need a mirror port on the switch.

### Can it read my encrypted traffic?

No. You see which site a program talks to, not what it says.

### Why is a manufacturer missing?

Recent phones use a random MAC address, which reveals nothing about the maker.

### No alerts. Am I safe?

Not necessarily. Voisin Malin looks for a short list of known problems. It can't detect everything.

## Build from source

You need Python 3.9 or later. On Linux and macOS, add `sudo` for capture.

```sh
git clone https://github.com/Mo3Tech/voisin-malin
cd voisin-malin
python -m voisin --demo                    # open the demo
python -m unittest discover -s tests       # run the tests
```

To create `dist/voisin-malin.exe`, on Windows:

```powershell
pip install pyinstaller
python build_exe.py
```

## Contributing

Bug reports are welcome, above all from Windows 10 and Windows 11 PCs. [Open an issue](https://github.com/Mo3Tech/voisin-malin/issues/new/choose), and leave out names, addresses and capture files. To change the code, read [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[MIT](LICENSE). The code was written for this project, from public standards. Two items come from elsewhere: the manufacturer list comes from the IEEE public registry, and `voisin-malin.exe` includes Python and the PyInstaller bootloader, each under its own open source licence.
