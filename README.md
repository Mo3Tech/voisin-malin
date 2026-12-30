<h1><img src="docs/icone.png" width="32" height="32" alt=""> Voisin Malin</h1>

**Your network talks all day. Voisin Malin tells you who is talking, to whom, and what looks wrong.**

A camera nobody recognises. A program on your PC talking to a site you don't know. The Internet goes down, and you can't tell whether to call your provider or restart the router. Voisin Malin answers these questions in plain language, with the fix to apply.

It is a free, open source network sniffer for Windows. One file, no account, no ads, and your data stays on your PC.

> [!NOTE]
> **The app's interface is in French.** *Voisin malin* means "clever neighbour". This page gives the English meaning of each section.

![The Réseau (Network) section: one window per address, lit blue when the device is known, red when it needs a look](docs/reseau.jpg)

<sub>Screenshots taken in the app's demo mode: the network shown is fictional.</sub>

> **Preview release.** The features are tested automatically on Windows Server 2022 and 2025. A desktop PC with Windows 10 or 11, and capture with Npcap, still have to be tested. See [what is tested](#what-is-tested).

## Install in 3 steps

1. Download `voisin-malin.exe` from the [releases](../../releases).
2. Double-click it. You don't need Python.
3. Answer **Yes** when Windows asks for administrator rights: capture needs them.

> [!NOTE]
> Windows may show "Windows protected your PC", because the file is not signed. First compare its hash with the one in the release: `Get-FileHash voisin-malin.exe`. If they match, choose **More info**, then **Run anyway**.

To try it without touching a real network, open a terminal in the file's folder:

```
.\voisin-malin.exe --demo
```

> [!WARNING]
> Only analyse a network that you own, or with its owner's written permission. Don't use Voisin Malin on an employer's or a client's network without authorisation.

## What it does

| Section in the app | What you see |
|---|---|
| **Réseau** (Network) | Every device found, with its name, IP, MAC address, manufacturer and first appearance. An alert flags each new device. One click tests 37 well-known ports. |
| **Trafic** (Traffic) | Packets sent and received, live. Filters by address, port and protocol. Save and open pcap and pcapng files. |
| **Conversations** | Who talks to whom, and which program on your computer is behind each connection. |
| **Alertes** (Alerts) | A risky port, a gateway that changes identity, a password sent in clear text. Each alert gives its severity and the fix to apply. |
| **Santé** (Health) | When the Internet goes down, where the fault is: your PC, the router, DNS or the provider. |

![The Trafic (Traffic) section](docs/trafic.jpg)

![The Alertes (Alerts) section](docs/alertes.jpg)

The map draws the network as a building: one window per address, lit when a device lives there. The panels are glass; their transparency adjusts from 40 to 60%, and the dark theme follows the Windows setting.

![The dark theme](docs/sombre.jpg)

### Filter examples

Filters accept English and French keywords.

```
dns
ip == 192.168.1.20 and port == 443
not (arp or mdns)
host contains example
```

## What is tested

Each feature is tested automatically in `voisin-malin.exe`, on Windows Server 2022 and 2025, on a small isolated network created for the test. You can read the test in [essai_windows.py](tests/essai_windows.py).

| Feature | Tested | Result | Known limit |
|---|---|---|---|
| Devices: name, IP, MAC, manufacturer, first appearance | Yes | Passed | The name checked is the PC's own. A device that doesn't announce its name stays "Sans nom" (unnamed). |
| Alert for a new device | Yes | Passed | The first scan is the reference: everything in it is treated as known. |
| Capture of packets sent and received | Yes | Passed | Without Npcap: IPv4 only, and a firewall exception to accept. |
| Filters by IP, port and protocol | Yes | Passed | |
| Export to pcap and reading it back | Yes | Passed | The last 50,000 packets at most. |
| Program behind each connection | Yes | Passed from 0.3 seconds | A near-instant connection can stay "inconnu" (unknown): 4 out of 5 in the test. |
| Outage of the PC, router, DNS or provider | Yes, all four | Passed | If your router ignores the tests, the app says it can't decide between the router and the provider. |
| Risky ports, with severity and fix | Yes | Passed | 37 well-known ports, not all 65,535. |
| Fake gateway, with severity and fix | Yes | Passed | A fake gateway already in place at launch can go unnoticed. |
| Double-click, window, closing, demo mode | Yes | Passed | |
| Clear message without administrator rights | Yes | Passed | The real click on the Windows permission prompt can't be automated. |
| Capture with Npcap (ARP and IPv6) | **No** | | Npcap is not installed on the test machines. |
| A real PC with Windows 10 or 11 | **No** | | To be tested before a final release. |

The code's own tests also run on Windows, Linux and macOS, with Python 3.9 and 3.13, and a real capture is made on each system.

## Limits

- **A PC can't see the whole network.** On a switch or on Wi-Fi, it sees its own traffic and the messages sent to everyone, not the exchanges between other devices. To see everything, you need a mirror port on the switch.
- **Without Npcap, capture on Windows shows IPv4 only.** Voisin Malin works without it. If Npcap is already installed, the app uses it to see ARP and IPv6 too.
- **Encrypted content stays encrypted.** You see which site a program talks to, not what it says.
- **The manufacturer is sometimes missing.** Recent phones use a random MAC address, which reveals nothing.
- **Wireshark decodes far more protocols.** For in-depth analysis, save as pcap and open the file in Wireshark.
- **No alert is not a guarantee.**

## Security and privacy

- **Read-only.** Voisin Malin attacks nothing, guesses no passwords and changes nothing on your devices.
- **Your consent first.** At first launch, it asks you to confirm that you have the right to analyse this network.
- **Your data stays on your PC.** The device list is kept in `%LOCALAPPDATA%\VoisinMalin`. Packets stay in memory and disappear when you close the app, unless you save them. A pcap file can contain personal information.
- **Internet only when you ask.** Starting the Santé section contacts 1.1.1.1 or 8.8.8.8, and the `--public-ip` option contacts api.ipify.org. To find device names, a scan looks up their local addresses with your usual DNS server.
- **Firewall.** Windows Firewall hides received packets. Voisin Malin offers to add an exception for its own file only, then removes it when capture stops. After a crash, it removes it at the next launch. When run from source, the exception applies to Python.
- **Local interface.** It opens in a Microsoft Edge window, listens only on your computer and requires a secret token.

## Command line

```
voisin-malin.exe scan                                  list the devices
voisin-malin.exe scan --json --output devices.json
voisin-malin.exe capture --filter "dns" --write day.pcap --rotate 100 --keep 10
voisin-malin.exe read day.pcap --filter "tls"
```

`scan` and `capture` ask for your consent the first time. In a script, add `--autorise` to confirm that you have the right to analyse the network. Messages are in French.

## From source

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
