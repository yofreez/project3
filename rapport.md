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