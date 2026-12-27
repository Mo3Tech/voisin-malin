# Voisin Malin

Analyseur de réseau local, gratuit et open source (licence MIT). Il liste les appareils, capture et explique le trafic, et signale les problèmes en français simple.

Tout le code a été écrit pour ce projet, à partir des normes publiques. Il n'utilise que Python 3.9 ou plus récent : aucune bibliothèque à installer, aucun compte, aucune télémétrie.

⚠️ Utilisez-le seulement sur un réseau qui vous appartient, ou avec l'accord écrit de son propriétaire. Ne l'utilisez pas sur le réseau d'un employeur ou d'un client sans autorisation.

## Démarrer

1. Installez Python depuis python.org.
2. Sous Windows, double-cliquez sur `Voisin-Malin.bat`. Il demande les droits d'administrateur, nécessaires pour la capture.
3. Sous Linux ou macOS : `sudo python3 voisin-malin.pyz`

Pour essayer sans risque, avec un réseau fictif : `python voisin-malin.pyz --demo`

## Ce qu'il fait

| Section | Contenu |
|---|---|
| Réseau | Une case par adresse, bleue si l'appareil est connu, rouge s'il est à vérifier. Nom, MAC, type probable, test de 37 ports avec la correction à faire. Nouvelle analyse toutes les 10 minutes si vous le voulez. |
| Trafic | Capture en direct, filtres, détail de chaque champ, octets, lecture d'une conversation, fichiers pcap et pcapng. |
| Conversations | Qui parle à qui, avec quel site, depuis quel programme de cet ordinateur. Délais, pertes, fichiers passés en HTTP simple. |
| Alertes | Passerelle usurpée, second serveur DHCP, test de ports, mots de passe en clair, SMB 1, vieux TLS, DNS suspect, nouvel appareil. |
| Santé | Dit si une panne vient de chez vous, du fournisseur ou du DNS, et garde la liste des pannes. |

Protocoles décodés en détail : Ethernet, VLAN, ARP, LLDP, IPv4, IPv6, TCP, UDP, ICMP, DNS, mDNS, LLMNR, DHCP, HTTP, TLS. D'autres sont reconnus par leur port ou leur signature.

## Filtres

```
dns
ip == 192.168.1.0/24 et port == 443
non (arp ou mdns)
site contient exemple
note == retransmission
```

## Ligne de commande

```
python voisin-malin.pyz scan                         liste les appareils
python voisin-malin.pyz scan --no-public-ip          sans contacter de service externe
python voisin-malin.pyz scan --json --output r.json
python voisin-malin.pyz capture --filter "dns" --write jour.pcap --rotate 100 --keep 10
python voisin-malin.pyz read jour.pcap --filter "tls"
```

## Limites

- Sur un réseau avec commutateur ou en Wi-Fi, un ordinateur voit son propre trafic et la diffusion, pas les échanges entre les autres appareils. Pour tout voir, il faut un port miroir sur le commutateur.
- Sous Windows sans Npcap, la capture montre seulement IPv4. Si Npcap est déjà installé, Voisin Malin s'en sert et voit aussi ARP et IPv6. Sinon, `pktmon` (inclus dans Windows) peut produire un pcapng que Voisin Malin ouvre.
- Le contenu chiffré reste chiffré.
- Wireshark décode beaucoup plus de protocoles. Les fichiers pcap passent de l'un à l'autre.
- Voisin Malin ne trouve pas tous les problèmes. Une absence d'alerte n'est pas une garantie.

## Vie privée

L'interface écoute seulement sur cet ordinateur et demande un jeton secret. La liste des appareils est gardée dans `%LOCALAPPDATA%\VoisinMalin` ou `~/.voisin-malin`. Les paquets restent en mémoire et disparaissent à la fermeture, sauf si vous les enregistrez. Un pcap peut contenir des renseignements personnels : traitez-le comme tel.

Voisin Malin contacte Internet dans deux cas : la section Santé (1.1.1.1, 8.8.8.8 et votre serveur DNS) quand vous la démarrez, et la commande `scan` (api.ipify.org) sauf avec `--no-public-ip`. La recherche des noms passe par votre serveur DNS habituel.

## Développer

```
python -m voisin --demo
python -m unittest discover -s tests
python build.py          crée dist/voisin-malin.pyz
```
