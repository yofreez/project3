## Analyse comparative de RevStealer et Rhadamanthys

## Sommaire
1. Objectif et périmètre
2. Constitution du corpus et environnement
3. Méthode d’analyse et niveau de preuve
4. Résultats comportementaux et réseau
5. Développement et validation des règles Sigma
6. Bilan des tests et comparaison des résultats
7. Limites, difficultés rencontrées et pistes d’amélioration
8. Conclusion
9. Sources et références
1. Objectif et périmètre
La question de recherche est la suivante :
Quels comportements de RevStealer et Rhadamanthys permettent de créer des règles de détection tout en limitant les faux positifs ?

J’ai analysé cinq échantillons à partir de rapports de sandbox et de captures réseau, puis développé quatre règles Sigma. Contrairement à mon étude de Lumma et RedLine, j’ai privilégié les comportements locaux, les communications réseau étant moins exploitables pour la détection.

## 2.Constitution du corpus et environnement
Pour cette étude, j’ai sélectionné trois échantillons RevStealer et deux Rhadamanthys.
Identifiant	Type / présentation rapportée	Capture associée	Destination réseau notable
REV-01	PE x64 ; VMProtect signalé	RevStealer01.pcap	board.skyworks[.]wiki
REV-02	Installateur NSIS x86	Revstealer02.pcap	board.skyworks[.]wiki
REV-03	PE x64 ; VMProtect signalé	Revstealer03.pcap	board.skyworks[.]wiki
RHADA-01	EXE Windows x64	Rhadamenthys01.pcap	download2284.mediafire[.]com — 199.91.155[.]25:443
RHADA-02	EXE Windows x64	Rhadamenthys02.pcap	217.156.67[.]101:443


Les échantillons ont été identifiés à partir de MalwareBazaar et de leurs empreintes SHA-256, disponibles en fin de rapport.

J’ai réalisé mes analyses sur Fedora Linux en utilisant :
- VirusTotal pour les rapports comportementaux ;
- Wireshark  pour les captures réseau ;
- Sysmon et Chainsaw pour les journaux Windows ;
- sigma-cli et Zircolite 4.10.2 pour vérifier et tester les règles ;
Les journaux Sysmon proviennent d’une ancienne machine virtuelle Windows. Aucune nouvelle VM n’était disponible et les malwares n’ont pas été exécutés directement.

## 3.Méthode d’analyse et niveau de preuve
J’ai commencé par relever les processus, fichiers, modifications du registre et communications observés dans les rapports de sandbox. J’ai ensuite étudié les PCAP afin de distinguer les connexions établies des simples tentatives et de vérifier si des données avaient été transmises.

J’ai veillé à ne pas considérer un accès à un fichier ou un échange chiffré comme une preuve de vol de données. Les PCAP et les rapports ne correspondent pas nécessairement à la même exécution.

Enfin, j’ai créé des événements JSONL à partir des comportements étudiés, puis testé les règles sur ces événements et sur des journaux Sysmon authentiques. Les tests positifs restent synthétiques.

## 4. Résultats comportementaux et réseau

### 4.1. Analyse de RevStealer

Les trois échantillons exécutent des composants dont les noms évoquent des logiciels légitimes. REV-01 et REV-03 lancent une copie dans le profil utilisateur, tandis que REV-02 utilise un installateur NSIS et lance notamment `RealtekSyncAgent.exe`.

Les rapports montrent également des modifications du registre liées au démarrage automatique, des manipulations mémoire et des vérifications de l’environnement.

L’analyse réseau a révélé des communications TLS vers `board.skyworks.wiki` dans les trois captures.

| Échantillon | Sessions TLS vers le domaine commun | Données applicatives chiffrées relevées par session |
|---|---:|---:|
| REV-01 | 15 | 226 octets |
| REV-02 | 6 | 226 octets |
| REV-03 | 6 | 226 octets |

Le contenu des échanges étant chiffré, je ne peux pas confirmer une exfiltration de données sensibles.

**Ce que j’en retiens :** les mécanismes de persistance et les noms de composants associés à leurs emplacements constituent des critères intéressants pour la détection.

### 4.2. Analyse de Rhadamanthys

RHADA-01 lance `SysWOW64\rundll32.exe`. Les rapports signalent des écritures mémoire et une modification du contexte d’un thread. VirusTotal montre également des créations répétées de Rundll32 et des lignes de commande sans argument apparent.

RHADA-02 présente une chaîne d’exécution comprenant `cmd.exe`, le renommage de `Rebate.jpg` en `Rebate.jpg.bat`, l’exécution du script et une extraction de fichiers.

| Échantillon | Résultat réseau principal | Exfiltration |
|---|---|---|
| RHADA-01 | TLS établi vers MediaFire ; environ 105,9 Mo reçus sur le flux principal | Non démontrée ; transfert principalement entrant |
| RHADA-02 | 8 tentatives TCP, 29 SYN vers la destination suspecte ; aucune réponse | Aucun échange applicatif avec cette destination |

**Ce que j’en retiens :** les deux échantillons présentent des comportements locaux différents, sans structure applicative réseau commune suffisamment documentée. J’ai donc retenu deux motifs de détection distincts.

### 4.3. Comparaison des cinq échantillons

**Tableau 1 — Comparaison des échantillons RevStealer**

| ID | Processus et fichiers observés | Persistance | Autres comportements | Réseau |
|---|---|---|---|---|
| REV-01 | `OneNoteShellManager.exe` dans `%LOCALAPPDATA%` ; copie et suppression du fichier initial signalées | `Run\OneNoteShellManager` ; données exactes de la valeur non documentées | Découverte système, manipulation mémoire, surveillance du presse-papiers | TLS vers domaine commun |
| REV-02 | `RealtekSyncAgent.exe` dans `%TEMP%` ; composants OneNote et Word rapportés | Run et `UserInitMprLogonScript` ; association exacte aux composants non établie | Accès navigateurs/wallets et modifications de sécurité rapportés | TLS vers domaine commun |
| REV-03 | `OneNoteRuntimeBroker.exe` dans `%LOCALAPPDATA%` ; copie et suppression du fichier initial signalées | `UserInitMprLogonScript` ciblant la copie | Découverte système et manipulation mémoire | TLS vers domaine commun |

**Tableau 2 — Comparaison des échantillons Rhadamanthys**

| ID | Processus et fichiers observés | Manipulation mémoire | Découverte | Réseau |
|---|---|---|---|---|
| RHADA-01 | `SysWOW64\rundll32.exe`, créations répétées et intervention de WerFault rapportées | Écritures mémoire et modification du contexte de thread | Processus, langue Windows | Téléchargement entrant MediaFire |
| RHADA-02 | `cmd.exe`, `Rebate.jpg.bat`, `Extract.scr` | Manipulations signalées | Processus, nom d’hôte, domaine | Connexions TCP non abouties |

**Résultat de la comparaison :** les deux familles présentent des comportements locaux intéressants, mais les motifs retenus ne sont pas tous communs à tous les échantillons d’une même famille. Les règles ne peuvent donc pas être présentées comme des signatures universelles de RevStealer ou de Rhadamanthys.