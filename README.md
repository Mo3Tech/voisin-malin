<h1><img src="docs/icone.png" width="32" height="32" alt=""> Voisin Malin</h1>

**Voyez ce qui se passe sur votre réseau, expliqué en français simple.**

Voisin Malin est un sniffer réseau gratuit et open source pour Windows 10 et 11. Il trouve les appareils branchés chez vous, montre le trafic de votre ordinateur et vous dit quoi faire quand quelque chose cloche. Un seul fichier, aucun compte, aucune publicité.

![La section Réseau : une case par adresse, bleue si l'appareil est connu, rouge s'il est à vérifier](docs/reseau.jpg)

<sub>Images prises dans l'application, en mode démo : le réseau montré est fictif.</sub>

## Installer en 3 étapes

1. Téléchargez `voisin-malin.exe` dans les [versions publiées](../../releases).
2. Double-cliquez dessus. Python n'est pas nécessaire.
3. Répondez **Oui** quand Windows demande les droits d'administrateur : la capture en a besoin.

> [!NOTE]
> Windows peut afficher « Windows a protégé votre ordinateur », car le fichier n'est pas signé. Comparez d'abord son empreinte avec celle de la version publiée : `Get-FileHash voisin-malin.exe`. Si elle est identique, choisissez **Informations complémentaires**, puis **Exécuter quand même**.

Pour essayer sans toucher à un vrai réseau, ouvrez un terminal dans le dossier du fichier :

```
.\voisin-malin.exe --demo
```

> [!WARNING]
> Analysez seulement un réseau qui vous appartient, ou avec l'accord écrit de son propriétaire. N'utilisez pas Voisin Malin sur le réseau d'un employeur ou d'un client sans autorisation.

## Ce qu'il fait

| Section | Ce que vous voyez |
|---|---|
| **Réseau** | Chaque appareil avec son nom, son IP, son adresse MAC, son fabricant et sa première apparition. Une alerte signale tout nouvel appareil. Un clic teste 37 ports connus. |
| **Trafic** | Les paquets envoyés et reçus, en direct. Filtres par adresse, port et protocole. Fichiers pcap et pcapng, à enregistrer ou à ouvrir. |
| **Conversations** | Qui parle à qui, et quel programme de votre ordinateur est derrière chaque connexion. |
| **Alertes** | Port à risque, passerelle qui change d'identité, mot de passe envoyé en clair. Chaque alerte donne sa gravité et la correction à faire. |
| **Santé** | Si Internet tombe, d'où vient la panne : votre PC, le routeur, le DNS ou le fournisseur. |

![La section Trafic](docs/trafic.jpg)

![La section Alertes](docs/alertes.jpg)

Les panneaux sont en verre, bleus et rouges. Leur transparence se règle de 40 à 60 %, et le thème sombre suit celui de Windows.

![Le thème sombre](docs/sombre.jpg)

### Exemples de filtres

```
dns
ip == 192.168.1.20 et port == 443
non (arp ou mdns)
site contient exemple
```

## Ce qui est testé

Chaque fonction est essayée automatiquement dans `voisin-malin.exe`, sous Windows Server 2022 et 2025, sur un petit réseau isolé créé pour l'essai. Vous pouvez relire l'essai dans [essai_windows.py](tests/essai_windows.py).

| Fonction | Testée | Résultat | Limite connue |
|---|---|---|---|
| Appareils : nom, IP, MAC, fabricant, première apparition | Oui | Réussi | Le nom vérifié est celui du PC. Un appareil qui n'annonce pas le sien reste « Sans nom ». |
| Alerte pour un nouvel appareil | Oui | Réussi | La première analyse sert de référence : tout y est considéré comme connu. |
| Capture des paquets envoyés et reçus | Oui | Réussi | Sans Npcap : IPv4 seulement, et une exception du pare-feu à accepter. |
| Filtres par IP, port et protocole | Oui | Réussi | |
| Export et relecture en pcap | Oui | Réussi | Les 50 000 derniers paquets au plus. |
| Programme derrière chaque connexion | Oui | Réussi dès 0,3 seconde | Une connexion presque instantanée peut rester « inconnu » : 4 sur 5 dans l'essai. |
| Panne du PC, du routeur, du DNS ou du fournisseur | Oui, les quatre | Réussi | Si votre routeur ignore les tests, l'application dit qu'elle hésite entre lui et le fournisseur. |
| Ports à risque, avec gravité et correction | Oui | Réussi | 37 ports connus, pas les 65 535. |
| Fausse passerelle, avec gravité et correction | Oui | Réussi | Une fausse passerelle déjà en place au lancement peut passer inaperçue. |
| Double-clic, fenêtre, fermeture, mode démo | Oui | Réussi | |
| Message clair sans droits d'administrateur | Oui | Réussi | Le vrai clic sur la fenêtre des droits de Windows n'est pas automatisable. |
| Capture avec Npcap (ARP et IPv6) | **Non** | | Npcap n'est pas installé sur les machines d'essai. |
| Vrai PC avec Windows 10 ou 11 | **Non** | | À essayer avant une version définitive. |

Les tests du code passent aussi sous Windows, Linux et macOS, avec Python 3.9 et 3.13, et une vraie capture est faite sur chacun.

## Limites

- **Un PC ne voit pas tout le réseau.** Avec un commutateur ou en Wi-Fi, il voit son propre trafic et les messages envoyés à tous, pas les échanges entre les autres appareils. Pour tout voir, il faut un port miroir sur le commutateur.
- **Sans Npcap, la capture sous Windows montre seulement IPv4.** Voisin Malin fonctionne sans lui. S'il est déjà installé, il s'en sert pour voir aussi ARP et IPv6.
- **Le contenu chiffré reste chiffré.** Vous voyez avec quel site un programme parle, pas ce qu'il dit.
- **Le fabricant manque parfois.** Les téléphones récents utilisent une adresse MAC aléatoire, qui ne révèle rien.
- **Wireshark décode beaucoup plus de protocoles.** Pour une analyse poussée, enregistrez en pcap et ouvrez le fichier dans Wireshark.
- **Une absence d'alerte n'est pas une garantie.**

## Sécurité et vie privée

- **Lecture seule.** Voisin Malin n'attaque rien, ne devine aucun mot de passe et ne change rien sur les appareils.
- **Votre accord d'abord.** Au premier lancement, il demande de confirmer que vous avez le droit d'analyser ce réseau.
- **Vos données restent sur votre PC.** La liste des appareils est gardée dans `%LOCALAPPDATA%\VoisinMalin`. Les paquets restent en mémoire et disparaissent à la fermeture, sauf si vous les enregistrez. Un fichier pcap peut contenir des renseignements personnels.
- **Internet, seulement si vous le demandez.** Démarrer la section Santé contacte 1.1.1.1 ou 8.8.8.8, et l'option `--public-ip` contacte api.ipify.org. Pour trouver le nom des appareils, l'analyse demande leurs adresses locales à votre serveur DNS habituel.
- **Pare-feu.** Le pare-feu Windows cache les paquets reçus. Voisin Malin vous propose une exception pour son seul fichier, puis la retire quand la capture s'arrête. Après un arrêt brutal, il la retire au prochain lancement. Depuis le code source, l'exception vise Python.
- **Interface locale.** Elle s'ouvre dans une fenêtre Microsoft Edge, n'écoute que sur votre ordinateur et exige un jeton secret.

## Ligne de commande

```
voisin-malin.exe scan                                  liste les appareils
voisin-malin.exe scan --json --output appareils.json
voisin-malin.exe capture --filter "dns" --write jour.pcap --rotate 100 --keep 10
voisin-malin.exe read jour.pcap --filter "tls"
```

`scan` et `capture` demandent votre accord la première fois. Dans un script, ajoutez `--autorise`.

## Depuis le code source

Il faut Python 3.9 ou plus récent, et aucune bibliothèque. Sous Linux et macOS, ajoutez `sudo` pour la capture.

```
python -m voisin --demo                    ouvrir la démo
python -m unittest discover -s tests       lancer les tests
python build.py                            créer dist/voisin-malin.pyz
python build_exe.py                        créer dist/voisin-malin.exe, sous Windows avec PyInstaller
```

## Licence

[MIT](LICENSE). Le code a été écrit pour ce projet, à partir des normes publiques.

Deux éléments viennent d'ailleurs : la liste des fabricants vient du registre public de l'IEEE, et `voisin-malin.exe` contient Python et le lanceur de PyInstaller, chacun sous sa propre licence libre.
