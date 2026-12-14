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

## Objectif et périmètre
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

## 5. Développement et validation des règles Sigma

**Sigma** permet de décrire des conditions de détection à partir de journaux d’événements. J’ai utilisé Zircolite

### 5.1. Règle Sigma RevStealer  Persistance

Ma première règle recherchait des modifications des clés de démarrage automatique pointant vers AppData ou Temp. Un test négatif a révélé un faux positif lié à une mise à jour légitime. J’ai donc ajouté les noms de composants observés.

**Règle complète revstealer_persistence.yml**

```yaml
title: RevStealer Suspicious Registry Persistence
id: 42b8bda2-61ce-4a81-91ef-7c81f932b001
status: experimental
description: Detects registry persistence associated with observed RevStealer components.
author: Yohan Boux
date: 2026-12-09

logsource:
    category: registry_set
    product: windows
detection:
    selection_registry:
        TargetObject|contains:
            - '\CurrentVersion\Run\'
            - '\Environment\UserInitMprLogonScript'
    selection_location:
        Details|contains:
            - '\AppData\'
            - '\Temp\'
            - '%LOCALAPPDATA%'
            - '%APPDATA%'
            - '%TEMP%'
    selection_component:
        Details|contains:
            - 'OneNoteShellManager.exe'
            - 'OneNoteRuntimeBroker.exe'
    condition: selection_registry and selection_location and selection_component
falsepositives:
    - Legitimate applications using identical executable names and persistence mechanisms
level: high
```

**Explication de la règle**

La règle cible les événements Sysmon ID 13. Elle combine le mécanisme de persistance (`TargetObject`), l’emplacement et le nom du composant (`Details`). L’association est documentée pour REV-03 ; les données exactes de la valeur Run de REV-01 restent inconnues et la couverture de REV-02 n’est pas établie.

**Validation de la règle**

```bash
python zircolite.py -e ../tests/revstealer/events_v2.jsonl --jsonl \
  -r ../revstealer_persistence.yml -p sysmon \
  -o ../tests/revstealer/results_v2_final.json

python zircolite.py -e ../evtx-benign/ \
  -r ../revstealer_persistence.yml -p sysmon \
  -o ../tests/revstealer/persistence_benign_results.json
```

**Résultat :** 2 détections sur les 2 scénarios positifs, aucune sur les 6 négatifs ni sur les 15 952 événements authentiques ID 13. .

### 5.2. Règle Sigma RevStealer  Exécution

J’ai créé une seconde règle pour détecter les composants observés dans les trois échantillons lorsqu’ils sont exécutés depuis AppData ou Temp.

**Règle complète  `revstealer_execution.yml` 

```yaml
title: RevStealer Suspicious Component Execution
id: 95af2a3c-6e91-4bc8-a5d7-21f0489c7e32
status: experimental
description: Detects execution of components associated with observed RevStealer samples from suspicious locations.
author: Yohan Boux

logsource:
    category: process_creation
    product: windows
detection:
    selection_component:
        Image|endswith:
            - '\OneNoteShellManager.exe'
            - '\OneNoteRuntimeBroker.exe'
            - '\RealtekSyncAgent.exe'
    selection_location:
        Image|contains:
            - '\AppData\'
            - '\Temp\'
    condition: selection_component and selection_location
falsepositives:
    - Legitimate applications using identical executable names in user directories
level: high
```

**Explication de la règle**

La règle cible les événements Sysmon ID 1. Elle vérifie le nom du processus et son emplacement. Elle ne dépend pas d’une IP ou d’un hash, mais reste liée aux noms des composants.

**Validation de la règle**

```bash
python zircolite.py -e ../tests/revstealer/execution_events.jsonl --jsonl \
  -r ../revstealer_execution.yml -p sysmon \
  -o ../tests/revstealer/execution_results.json

python zircolite.py -e ../evtx-benign/ \
  -r ../revstealer_execution.yml -p sysmon \
  -o ../tests/revstealer/execution_benign_results.json
```

**Résultat :** les 3 scénarios positifs reconstruits sont détectés, sans alerte sur les 6 négatifs ni sur les 758 événements authentiques ID 1.

### 5.3. Règle Sigma Rhadamanthys  Double extension

Lors de l’analyse de RHADA-02, j’ai observé l’exécution d’un script portant une double extension. 

**Règle complète `rhadamanthys_execution.yml` 

```yaml
title: Suspicious Double Extension Script Execution
id: b7f142ce-3d82-4c65-9a21-6e084d2f7103
status: experimental
description: Detects direct command interpreter execution of scripts disguised as image files.
author: Yohan Boux
date: 2026-12-09
modified: 2026-12-09

logsource:
    category: process_creation
    product: windows
detection:
    selection_process:
        Image|endswith: '\cmd.exe'
    selection_execution:
        CommandLine|re: '(?i)\s/[ck]\s+"?(?:[a-z]:\\|\.\\)[^"\r\n]*\.(?:jpg|jpeg|png)\.(?:bat|cmd)(?:"|\s|$)'
    condition: selection_process and selection_execution
falsepositives:
    - Legitimate execution of scripts with unusual double extensions
    - Authorized security testing
level: medium
```

**Explication de la règle**

La règle recherche `cmd.exe` et une ligne de commande correspondant à l’invocation d’un script à double extension image et batch/CMD. Les extensions autres que `.jpg.bat` sont des généralisations. La ligne de commande originale complète n’est pas disponible et l’expression régulière ne couvre pas toute la syntaxe de cmd.exe.

**Validation de la règle**

```bash
sigma check ../rhadamanthys_execution.yml

python zircolite.py -e ../tests/rhadamanthys/execution_events_v3.jsonl --jsonl \
  -r ../rhadamanthys_execution.yml -p sysmon \
  -o ../tests/rhadamanthys/execution_results_v4.json

python zircolite.py -e ../tests/rhadamanthys/execution_validation_v4.jsonl --jsonl \
  -r ../rhadamanthys_execution.yml -p sysmon \
  -o ../tests/rhadamanthys/validation_results_v4.json

python zircolite.py -e ../evtx-benign/ \
  -r ../rhadamanthys_execution.yml -p sysmon \
  -o ../tests/rhadamanthys/execution_benign_results_v4.json
```

**Résultat :** les 6 scénarios positifs sont détectés, sans alerte sur les 12 négatifs ni sur les 758 événements authentiques.

### 5.4. Règle Sigma Rhadamanthys  Rundll32

Les rapports de RHADA-01 montrent la création de Rundll32 sans argument apparent. J’ai donc retenu ce motif sans imposer de chemin au processus parent.

**Règle complète `rhadamanthys_rundll32.yml` 

```yaml
title: Rundll32 Execution Without Arguments
id: 5e729ae1-9c34-4f82-b672-1d3e87a62c91
status: experimental
description: Detects SysWOW64 Rundll32 execution without arguments as observed in RHADA-01 process tree.
author: Yohan Boux
date: 2026-12-09

logsource:
    category: process_creation
    product: windows
detection:
    selection_image:
        Image|endswith: '\SysWOW64\rundll32.exe'
    selection_command:
        CommandLine|re: '(?i)^\s*"?(?:[a-z]:\\Windows|%windir%)\\SysWOW64\\rundll32\.exe"?\s*$'
    condition: selection_image and selection_command
falsepositives:
    - Legitimate Rundll32 execution without arguments
    - Administrative testing
    - Software execution errors
level: medium
```

**Explication de la règle**

La règle cible les événements Sysmon ID 1 et vérifie que la ligne de commande contient uniquement le chemin de Rundll32 dans SysWOW64, avec ou sans guillemets. Elle ne détecte pas directement l’injection mémoire.

**Validation de la règle**

```bash
python zircolite.py -e ../evtx-benign/ \
  -r ../rhadamanthys_rundll32.yml -p sysmon \
  -o ../tests/rhadamanthys/rundll32_benign_results.json

python zircolite.py -e ../tests/rhadamanthys/rundll32_events.jsonl --jsonl \
  -r ../rhadamanthys_rundll32.yml -p sysmon \
  -o ../tests/rhadamanthys/rundll32_results.json
```

**Résultat :** les 3 scénarios positifs sont détectés. Les 4 autres scénarios négatifs et les 758 événements authentiques ne déclenchent rien. .

J’ai également écarté une règle de découverte système dont les commandes n’étaient pas démontrées dans les rapports.


## 6. Bilan des tests et comparaison des résultats

Les métriques concernent uniquement les événements synthétiques étiquetés.

| Règle | Événements authentiques traités | Alertes | Durée rapportée |
|---|---:|---:|---:|
| RevStealer persistance | 15 952 | 0 | 2,6 s |
| RevStealer exécution | 758 | 0 | 1,7 s |
| Rhadamanthys double extension | 758 | 0 | 1,7 s |
| Rhadamanthys Rundll32 | 758 | 0 | 1,7 s |

Les trois règles ID 1 utilisent le même corpus de 758 événements. Les journaux authentiques ne sont pas individuellement étiquetés : l’absence d’alerte ne garantit pas l’absence de faux positifs .

## 7. Limites, difficultés rencontrées et pistes d’amélioration

Ma principale difficulté a été de transformer les observations de sandbox en règles sans ajouter de comportements non démontrés. J’ai également rencontré des différences de comptage entre Chainsaw et Zircolite, dont la cause n’a pas été établie. Les résultats utilisent les comptages Zircolite.

L’étude reste limitée à cinq échantillons. Les tests positifs sont synthétiques ce qui limite l’évaluation des détections liées aux manipulations mémoire.

Pour aller plus loin, j’aimerais tester les règles sur des journaux issus d’analyses contrôlées des malwares, élargir le corpus légitime et évaluer les alertes dans un SIEM.

## 8. Conclusion

Ce projet m’a permis de passer de l’analyse des échantillons à la création de quatre règles Sigma expérimentales, sans dépendre directement des infrastructures réseau.

Sur les 43 événements synthétiques, les règles détectent les 14 scénarios positifs et produisent un seul faux positif. Aucune alerte n’a été observée sur les journaux authentiques étudiés.

**Ce que j’en retiens :** les tests négatifs sont essentiels pour améliorer la précision d’une règle. Ces résultats valident son fonctionnement sur les événements préparés, mais ne garantissent pas son efficacité sur toutes les variantes des deux familles.

