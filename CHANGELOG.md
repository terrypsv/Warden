# Journal des versions

## 1.9.0 - 2026-12-29

### Ajouté

- Page de manuel, installée avec la commande sous Linux et macOS.
- Une campagne de bout en bout et une description de l'architecture.
- `scripts/banc.sh` rejoue cette campagne sur un réseau jetable, quatre zones et
  un vrai pare-feu. La CI le lance à chaque changement.
- Un test compare le manuel et le README aux options réelles.

## 1.8.0 - 2026-12-29

### Ajouté

- **IPv4 et IPv6 dans la même passe.** `cidr6` et `probe6` ajoutent un côté IPv6 à
  une zone. Il a ses propres verdicts, `zone/ipv6`, et rien de prouvé sur une
  famille ne compte pour l'autre. `discover` et le contrôle de localité suivent.
- `warden listen -addr 0.0.0.0,::` écoute sur les deux familles.
- Les passages sans route depuis la machine de la sonde tiennent en une ligne.
- `SECURITY.md`, politique de signalement des failles, avec un canal privé sur GitHub.

### Corrigé

- Dans le rapport JSON, `declared` n'est plus écrit sur les constats de zone. Il y
  valait `false` par défaut, ce que le contrat de la suite interdit.

### Changé

- La copie du schéma de constat est celle de la référence de la suite, scellée par
  un test. Un rapport complet est figé, tout changement de format se voit.
- Accents rétablis dans le NOTICE, la matrice d'exemple et le schéma.

## 1.7.2 - 2026-12-28

Le programme ne change pas.

### Corrigé

- Les binaires sont de nouveau reproductibles. Ceux de la 1.7.1 viennent bien du
  code publié et leur signature est valable, mais un fichier de notes écrit avant
  la compilation les a marqués comme construits depuis un dépôt modifié. Leur
  empreinte ne peut donc pas être retrouvée en les recompilant.
- La publication recompile depuis un clone neuf et s'arrête si le résultat
  diffère.

## 1.7.1 - 2026-12-28

Le programme ne change pas, seule sa publication change.

### Sécurité

- Chaque fichier publié porte une signature Sigstore et une attestation de
  provenance, à vérifier avec `gh attestation verify`.
- L'inventaire des composants est joint au format CycloneDX, signé lui aussi.
- La signature se fait dans un job séparé, qui n'exécute aucun code du dépôt ni
  aucun outil tiers.
- La construction est reproductible, le README donne les commandes pour refaire
  un binaire et comparer son empreinte.

### Changé

- Les notes de chaque version viennent de ce journal. Une version qui n'y figure
  pas ne peut plus être publiée.

## 1.7.0 - 2026-12-28

### Ajouté

- `installer.sh` pour Linux et macOS, `installer.ps1` pour Windows, joints à
  chaque version. Installation pour le compte courant, sans `sudo` ni droits
  d'administration, empreinte SHA-256 vérifiée avant usage.
- `--version` pour choisir une version, `--dev` pour lier la commande à un clone.
- Avertissement quand une autre commande `warden` passe avant dans le PATH.

## 1.6.0 - 2026-12-28

### Sécurité

- **Un écouteur se prouve par défi et réponse.** L'ancienne bannière portait un
  jeton en clair, qu'une machine de la zone pouvait copier pour faire passer la
  zone en mode strict. La réponse est un HMAC-SHA256 lié au défi, à l'adresse, au
  port et à la version. Le rejeu et le relais depuis une autre machine échouent.
- `discover` n'écarte plus un service qui imite la bannière.

### Ajouté

- `warden secret` crée le secret d'une campagne, 256 bits, en accès réservé.
- `-secret-file` et la variable `WARDEN_SECRET`.
- `listener_proof` dans le contexte du rapport, `challenge` ou `banner`.

### À prévoir

- `preflight` et `verify -listener` demandent un secret. Pour garder l'ancienne
  bannière et son jeton, ajouter `-trust-banner`.
- Mettre à jour la sonde et les écouteurs ensemble. Un écouteur 1.5.0 ou
  antérieur ne sait pas répondre à un défi.

## 1.5.0 - 2026-12-28

### Corrigé

- **Une cible éteinte ne passe plus pour une cible bloquée.** Le silence d'un
  flux interdit donnait `pass` même quand rien ne prouvait que la machine était
  allumée. Il donne maintenant `review`, sauf si un port de la cible a répondu
  pendant et après la mesure. Un rapport antérieur dont une zone n'avait aucun
  port ouvert ne prouve pas son cloisonnement.
- Une adresse sans route depuis la machine de la sonde donne `error`, elle
  comptait comme un blocage.

### Ajouté

- `witness`, un port témoin par zone, contrôlé avant et après la mesure.
- `attested`, l'attestation de l'opérateur pour une zone totalement isolée,
  recopiée dans le rapport.
- `proven_zones`, `attested_zones` et `unproven_zones` dans le contexte du
  rapport, et une preuve de type `liveness` sur chaque flux silencieux.

### Changé

- Affichage allégé. La barrière s'écrit `|`, `:` ou `?` entre de simples tirets
  sur tous les systèmes, une seule étape suivante est proposée, et l'écouteur
  n'est mentionné que s'il a été demandé.

### À prévoir

- Une zone entièrement bloquée passe de `pass` à `review` tant qu'elle n'a pas
  d'attestation. Le code de sortie ne change pas, le compte `review` de `-brief`
  augmente.

## 1.4.0 - 2026-12-27

### Corrigé

- Un écouteur lent à répondre, sur une machine chargée, est confirmé dans la
  limite de `-timeout`. L'attente était fixée à une demi-seconde, et la zone
  perdait son mode strict.

### Ajouté

- Nouvel affichage, en registre de poste-frontière. Le verdict vient en
  premier, puis une frontière par bloc, avec une barrière pleine, rompue ou
  douteuse entre les deux zones.
- Couleur sur un terminal, coupée par `NO_COLOR`, `TERM=dumb`, une redirection
  ou `-color never`.
- Avancement affiché pendant une mesure de plus d'une seconde, sur un terminal
  seulement.

### Changé

- Tous les messages sont en français avec leurs accents, erreurs de matrice
  comprises. Les textes du rapport JSON aussi (titres, remédiations,
  `expected` et `observed`). Les champs, les identifiants, les statuts et la
  version du schéma ne changent pas.
- `warden help` tient sur un écran, les exemples avant les options.
- `-brief` et les codes de sortie ne changent pas.

## 1.3.0 - 2026-12-26

Cette version ferme la phase 1 de la feuille de route, un outil fiable et sûr.

### Corrigé

- **Une mesure interrompue ne rend plus de verdict.** Les sondes annulées par
  Ctrl+C comptaient comme des flux bloqués, donc conformes, avec le code 0.
  Warden s'arrête maintenant sans verdict ni rapport, avec le code 130. Un
  rapport 1.2.1 ou antérieur issu d'une mesure interrompue est à refaire.
- Une mesure dont aucune sonde n'aboutit sort en code 2 au lieu d'être
  annoncée conforme.
- `discover -out` écrit toujours son rapport. Quand rien ne répondait, l'ancien
  fichier restait en place et passait pour le résultat courant.
- `discover` signale les sondes en erreur au lieu de les compter comme des
  ports fermés.
- Un refus de connexion est reconnu quelle que soit la langue du système.
- Une bannière reçue en plusieurs morceaux est lue en entier.
- L'écouteur ne perd plus un port après une erreur passagère.
- Les erreurs d'usage sortent toutes en code 1. Un argument oublié au milieu
  des options est refusé, il faisait ignorer en silence celles qui suivaient.
- Le détail des contrôles UDP et ICMP annonce l'agent pour la v2.0.0.

### Sécurité

- Les bannières distantes sont neutralisées avant affichage et avant écriture
  dans le rapport. Un service hostile pouvait envoyer des séquences de
  contrôle au terminal de l'opérateur.
- Le rapport dit si le contrôle de localité a été désactivé.
- Les rapports sont lisibles par leur seul propriétaire sous Linux et macOS.
- Le nombre de contrôles, de sondes simultanées, de ports en écoute et la
  taille de la matrice sont bornés.
- Une matrice à plusieurs documents YAML est refusée, seul le premier était lu.
- Le modèle de menace de l'outil est écrit, dans `docs/THREAT_MODEL.md`.

### Changé

- `warden version` affiche « Warden 1.3.0 par Terry PASSAVE ».
- L'aide demandée s'affiche sur la sortie standard.
- `-parallel`, `-timeout`, `-duration` et `-token` refusent une valeur
  invalide au lieu de la remplacer ou de l'ignorer.
- Passage à Go 1.27.5. macOS 13 devient le minimum.

### Chaîne de construction

- Tests natifs sur les six plateformes publiées, arm64 compris.
- staticcheck, gosec, govulncheck et fuzzing en CI.
- Actions épinglées par empreinte de commit, suivies chaque mois.
- La publication compile avec la version de Go déclarée par le module.

[1.9.0](https://github.com/terrypsv/Warden/compare/v1.8.0...v1.9.0)
[1.8.0](https://github.com/terrypsv/Warden/compare/v1.7.2...v1.8.0)
[1.7.2](https://github.com/terrypsv/Warden/compare/v1.7.1...v1.7.2)
[1.7.1](https://github.com/terrypsv/Warden/compare/v1.7.0...v1.7.1)
[1.7.0](https://github.com/terrypsv/Warden/compare/v1.6.0...v1.7.0)
[1.6.0](https://github.com/terrypsv/Warden/compare/v1.5.0...v1.6.0)
[1.5.0](https://github.com/terrypsv/Warden/compare/v1.4.0...v1.5.0)
[1.4.0](https://github.com/terrypsv/Warden/compare/v1.3.0...v1.4.0)
[1.3.0](https://github.com/terrypsv/Warden/compare/v1.2.1...v1.3.0)
