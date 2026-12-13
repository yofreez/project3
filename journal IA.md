## ChatGPT · Analyse réseau des stealers

Demande : identifier les communications C2 à partir des captures PCAP.
Gardé   : la méthodologie de filtrage du trafic réseau.
Corrigé : la confusion entre le trafic légitime du système et les communications malveillantes.
Rejeté  : l'identification de certaines adresses IP comme serveurs C2 sans preuve suffisante.
Commit  : [IA 1]

## ChatGPT · Élaboration des règles Sigma pour Rhadamanthys

Demande : élaborer des règles Sigma à partir des comportements observés de Rhadamanthys.
Gardé   : la structure des règles et les événements Sysmon ciblés.
Corrigé : les conditions de détection trop restrictives pouvant empêcher la détection de certaines variantes.
Rejeté  : les indicateurs statiques trop spécifiques à un échantillon.
Commit  : [IA 2]