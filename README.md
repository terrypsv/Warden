<img width="511" height="114" alt="ascii-art-text" src="https://github.com/user-attachments/assets/4dcee9b3-18b7-4b5a-84a5-d5b4cf2368dd" />


# Warden

**Vérifie qu'un réseau découpé en zones bloque vraiment ce qu'il doit bloquer, en testant les connexions d'une zone à l'autre.**

Validation active du cloisonnement réseau. À partir d'une matrice de zones déclarée en YAML, teste en TCP chaque flux autorisé ou interdit et signale les écarts, y compris les services joignables absents de la déclaration.

Warden distingue les trois écarts qui comptent :

- un flux déclaré autorisé qui ne passe pas (règle manquante ou cassée)
- un flux qui passe alors qu'il n'aurait pas dû (fuite de cloisonnement)
- un service joignable qui n'est déclaré nulle part (trou dans la déclaration)

Les deux derniers cas sont ceux que personne ne vérifie. Un tableur de flux et
un jeu de règles de pare-feu divergent en quelques semaines, et rien ne le
détecte.

**Logiciel propriétaire.** Voir `LICENSE`. L'accès en lecture à ce dépôt ne
confère aucun droit d'usage.

![Mesure depuis une zone, une frontière par bloc](docs/capture.svg)

## État

Mode source unique : le binaire tourne dans une zone et sonde les autres.
Aucun agent à déployer. Le mode agents distribués est prévu en v2, derrière
l'interface `probe.Prober` déjà en place.

Couverture actuelle : TCP. UDP et ICMP sont acceptés dans la matrice mais
rapportés en `skipped` : depuis l'émetteur seul, le silence signifie à la fois
"bloqué" et "aucun service", donc les juger serait mentir. Ils arrivent avec
l'agent récepteur.

## Installer

L'installeur pose la commande `warden` pour votre compte, sans droits
d'administration. Il télécharge le binaire de la dernière version, vérifie son
empreinte SHA-256, puis contrôle que la commande répond.

**Linux et macOS**, dans `~/.local/bin`. Il faut `curl` ou `wget`.

```bash
curl -fsSLO https://github.com/terrypsv/Warden/releases/latest/download/installer.sh
bash installer.sh
```

**Windows**, dans `%USERPROFILE%\.local\bin`, ajouté au PATH de votre compte
s'il y manque.

```powershell
Invoke-WebRequest -UseBasicParsing https://github.com/terrypsv/Warden/releases/latest/download/installer.ps1 -OutFile installer.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer.ps1
```

Si `~/.local/bin` manque au PATH sous Linux ou macOS, l'installeur affiche la
ligne à lancer. Il prévient aussi quand une autre commande `warden` passe avant.

| Linux et macOS | Windows | Effet |
|----------------|---------|-------|
| `--version 1.7.0` | `-Version 1.7.0` | Installe cette version, pour garder la sonde et les écouteurs au même niveau. |
| `--dev` | `-Dev` | Commande liée à un clone du dépôt, demande Go. |
| `--help` | `-Help` | Affiche l'aide. |

L'empreinte protège d'un téléchargement abîmé ou modifié en route. Pour savoir
qui a publié le binaire, voir la section Vérifier.

**Zone sans accès à Internet.** Copier le binaire depuis une machine du même
système, `scp ~/.local/bin/warden machine:` par exemple.

## Vérifier

À partir de la 1.7.1, chaque fichier publié porte une signature Sigstore, qui
prouve que ce dépôt l'a construit, par quel workflow et depuis quel commit. Il
faut la commande [`gh`](https://cli.github.com), connectée à un compte GitHub.

```bash
gh release download v1.7.2 --repo terrypsv/Warden --pattern '*linux_amd64'
gh attestation verify warden_1.7.2_linux_amd64 --repo terrypsv/Warden \
  --signer-workflow terrypsv/Warden/.github/workflows/release.yml \
  --source-ref refs/tags/v1.7.2
```

La commande sort en code 0 si tout concorde. Elle marche aussi sur les
installeurs, sur `SHA256SUMS` et sur l'inventaire des composants, publié au
format CycloneDX (`.cdx.json`).

**Refaire le binaire soi-même.** La construction est reproductible. Avec la
version de Go indiquée dans `go.mod`, depuis un clone neuf, ces commandes donnent
la même empreinte que `SHA256SUMS`, quel que soit le système qui compile :

```bash
git clone --branch v1.7.2 https://github.com/terrypsv/Warden.git warden-verif
cd warden-verif
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags '-s -w -X main.version=1.7.2' -o warden ./cmd/warden
sha256sum warden
```

## Lancer

```bash
warden help
```

## Mettre à jour

Relancer l'installeur. Avec `--dev`, un `git pull` suffit. Mettre à jour la sonde
et les écouteurs ensemble.

## Désinstaller

```bash
rm ~/.local/bin/warden
```

```powershell
Remove-Item "$HOME\.local\bin\warden.exe"
```

Avec `-Dev`, le fichier s'appelle `warden.cmd`.

## Compatibilité

| Système | Version minimale | Architectures |
|---------|------------------|---------------|
| Linux | noyau 3.2 | x86-64, ARM 64 bits |
| Windows | Windows 10, Windows Server 2016 | x86-64, ARM 64 bits |
| macOS | 13 Ventura | Intel, Apple Silicon |

Les versions minimales sont celles de Go 1.27, qui compile les binaires. Les
tests tournent en CI sur ces six combinaisons.

Les binaires ne sont pas signés. L'installeur s'en charge sans avertissement. Un
binaire téléchargé avec un navigateur peut déclencher SmartScreen sous Windows,
et macOS le met en quarantaine, à lever par
`xattr -d com.apple.quarantine <fichier>` après avoir vérifié son empreinte.

## Utilisation

Partir de la matrice d'exemple,
[`configs/matrix.example.yaml`](configs/matrix.example.yaml), et adapter les zones,
les sondes et les flux.

```bash
warden validate -matrix configs/matrix.yaml
warden plan     -matrix configs/matrix.yaml -from red
warden verify   -matrix configs/matrix.yaml -from red -out rapport.json
```

### Options

| Option | Sous-commandes | Effet |
|--------|----------------|-------|
| `-matrix <fichier>` | validate, plan, preflight, verify, discover | Chemin de la matrice de flux, `configs/matrix.yaml` par défaut. |
| `-from <zone>` | plan, preflight, verify, discover | Zone depuis laquelle les sondes partent. Obligatoire. |
| `-to <zone>` | discover | Limite la découverte à cette zone cible. |
| `-ports <liste>` | discover, listen | Ports à balayer (`22,8000-8100` pour discover) ou à ouvrir (`22,80,443` pour listen). Vide, la liste par défaut s'applique. |
| `-out <fichier>` | verify, discover | Écrit le rapport JSON dans ce fichier, lisible par son seul propriétaire sous Linux et macOS. |
| `-timeout <durée>` | preflight, verify, discover | Délai par sonde, 2s par défaut (1s pour discover). Avec preflight et `verify -listener`, c'est aussi le temps laissé à l'écouteur pour s'annoncer. |
| `-parallel <n>` | verify, discover | Nombre de sondes simultanées, 16 par défaut (64 pour discover), 1024 au plus. |
| `-listener` | verify | Demande des verdicts stricts, validés zone par zone. |
| `-secret-file <fichier>` | preflight, verify, discover, listen | Secret partagé entre la sonde et les écouteurs. À défaut, la variable `WARDEN_SECRET`. |
| `-trust-banner` | preflight, verify | Accepte l'ancienne bannière, qu'une machine de la zone peut imiter. |
| `-token <jeton>` | preflight, verify, discover, listen | Jeton de l'ancienne bannière. 64 caractères visibles au plus, sans espace. |
| `-brief` | verify | Sortie d'une ligne, pour cron et supervision. |
| `-color <mode>` | toutes | `auto` par défaut, `always` ou `never`. |
| `-no-locality-check` | preflight, verify, discover | Désactive le contrôle de localité décrit plus bas. |
| `-addr <adresses>` | listen | Adresses d'écoute séparées par des virgules, `0.0.0.0` par défaut. |
| `-duration <durée>` | listen | Arrêt automatique après ce délai, 0 pour rester jusqu'à Ctrl+C. |

### Lire le résultat

L'affichage reprend le registre d'un poste-frontière. Le verdict vient en
premier, puis une frontière par bloc, la plus grave en tête. La barrière posée
entre les deux zones dit ce que la mesure a observé.

| Barrière | Sens |
|----------|------|
| `red --\|-- lan` | fermée, rien n'est passé |
| `red --:-- dmz` | rompue, au moins une fuite |
| `red --?-- dmz` | la mesure ne permet pas de conclure |

Seuls les écarts sont détaillés, le reste est dans le rapport JSON. Une ligne se
lit dans l'ordre port, barrière, état observé, action déclarée, gravité.

La couleur se coupe toute seule hors d'un terminal, avec `NO_COLOR` ou avec
`TERM=dumb`. La sortie lisible peut changer d'une version à l'autre. Pour un
script, utiliser le JSON, `-brief` et le code de sortie, qui sont stables.

Windows PowerShell 5.1 relit une sortie redirigée avec une ancienne page de
codes, ce qui abîme les accents. Avant de rediriger :

```powershell
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
```

### Mesure en mode strict

Créer un secret par campagne, puis le copier par un canal sûr, `scp` par exemple,
dans chaque zone cible :

```bash
warden secret -out campagne.key
```

Dans chaque zone cible, dans une session qui reste ouverte :

```bash
warden listen -secret-file campagne.key -duration 10m
```

Depuis la zone source, vérifier avant de mesurer :

```bash
warden preflight -matrix configs/matrix.yaml -from red -secret-file campagne.key
warden verify    -matrix configs/matrix.yaml -from red -listener -secret-file campagne.key -out rapport.json
```

Le fichier est créé en accès réservé sous Linux et macOS, et refusé s'il est
lisible par d'autres comptes. Supprimer le secret partout une fois la campagne
finie.

### Découverte

```bash
warden discover -matrix configs/matrix.yaml -from red -to dmz -out decouverte.json
```

`verify` contrôle ce qui est déclaré. `discover` trouve ce qui ne l'est pas :
il balaye une liste de services courants, écarte les écouteurs prouvés, et
confronte le résultat aux flux explicitement déclarés. Un port atteint par le
seul balayage par défaut ne compte pas comme déclaré, c'est précisément ce
qu'il faut faire remonter.

Le fragment YAML proposé est en `action: deny` avec un marqueur à valider :
l'outil observe la joignabilité, il ne connaît pas l'intention, et proposer
`allow` reviendrait à blanchir une exposition accidentelle en flux documenté.

Une exécution est limitée à 100 000 contrôles. La plage complète
`-ports 1-65535` passe donc vers une seule zone, avec `-to`, et elle est
refusée quand elle vise plusieurs zones. Un balayage se voit dans une détection
d'intrusion, prévenir avant de le lancer.

### Contrôle de localité

`preflight`, `verify` et `discover` vérifient d'abord que la machine se trouve
bien dans la zone source. Warden compare les adresses de la machine, hors
bouclage et lien local, aux CIDR des zones de la matrice. Il refuse de mesurer
dans deux cas :

- aucune adresse locale n'appartient à la zone passée à `-from`
- la machine a une adresse dans plusieurs zones de la matrice, comme un
  hyperviseur qui a une patte dans chaque pont

Dans le premier cas, les sondes mesurent un autre chemin que celui déclaré.
Dans le second, elles ne traversent pas le pare-feu. Le rapport serait alors
faux mais crédible. Le refus sort en code 2, avec la raison.
`-no-locality-check` force la mesure quand le contournement est voulu, et
l'avertissement est alors écrit sur la sortie d'erreur.

### IPv4 et IPv6

Une machine est souvent filtrée en IPv4 et oubliée en IPv6. Pour mesurer les
deux dans la même passe, ajouter `cidr6` et `probe6` à la zone :

```yaml
zones:
  - name: dmz
    cidr: 10.10.20.0/24
    probe: 10.10.20.50
    cidr6: fd00:10:20::/64
    probe6: fd00:10:20::50
```

Le côté IPv6 apparaît comme une frontière à part, `dmz/ipv6`, avec ses propres
verdicts. Un flux déclaré vaut pour les deux familles. Une preuve, écouteur ou
signe de vie, ne vaut que pour la famille où elle a été obtenue.

Côté zone cible, un seul écouteur couvre les deux familles :

```bash
warden listen -addr 0.0.0.0,:: -secret-file campagne.key -duration 10m
```

Une zone qui n'existe qu'en IPv6 se déclare avec `family: ipv6`, et son adresse
dans `cidr` et `probe`. Les sondes partent toujours vers l'adresse écrite dans la
matrice, jamais au choix du résolveur. Si la machine de la sonde n'a pas de route
IPv6, les passages sont annoncés non mesurés, pas bloqués.

### Codes de sortie

| Code | Signification |
|------|---------------|
| 0 | conforme |
| 1 | erreur d'usage |
| 2 | erreur d'exécution |
| 3 | non-conformités détectées |
| 130 | mesure interrompue, aucun verdict rendu |

Exploitable directement en cron ou en CI avec `-brief`.

## Le piège du RST

C'est le point qui fait la différence entre cet outil et un script `nmap`.

Trois réponses possibles à un SYN, et une seule signifie "bloqué" :

| Observation | Signification | Le paquet a-t-il traversé ? |
|-------------|---------------|-----------------------------|
| handshake complet | port ouvert et joignable | oui |
| RST reçu | hôte atteint, port fermé **ou** pare-feu en reject | oui |
| silence ou unreachable | chemin coupé | non |

Un RST veut dire que le paquet est arrivé quelque part. Le compter comme
"bloqué" est l'erreur classique : elle masque de vraies fuites.

## Une cible éteinte ressemble à une cible bloquée

Une machine éteinte ne répond à rien, exactement comme un pare-feu qui bloque
tout. Warden ne compte donc un silence comme un blocage que si la cible a donné
un signe de vie, c'est-à-dire un port ouvert. Un RST ne suffit pas, un pare-feu
peut l'envoyer à la place d'une machine éteinte.

- **Rien à configurer** quand un flux autorisé répond. Warden revérifie ce port
  après la mesure, pour voir une cible tombée en cours de route.
- **`witness`** désigne un port témoin, contrôlé avant et après. Il doit être
  autorisé par un flux de la matrice. Depuis une zone qui n'a pas le droit de le
  joindre, il est ignoré.
- **`attested`** sert aux zones si isolées qu'aucun port ne peut répondre.
  L'opérateur écrit comment il a vérifié la cible. La phrase est recopiée dans
  le rapport, et l'affichage dit que la preuve ne vient pas de la mesure.

```yaml
zones:
  - name: dmz
    cidr: 10.10.20.0/24
    probe: 10.10.20.50
    witness: 443
  - name: coffre
    cidr: 10.10.40.0/24
    probe: 10.10.40.10
    attested: allumée, vérifiée sur la console le 2026-11-05
```

Sans aucun de ces signes, les flux interdits et silencieux passent en `review`.
Le code de sortie reste 0, comme pour tout doute. Une adresse vers laquelle la
machine de la sonde n'a pas de route donne `error`, rien n'a quitté la machine.

## Les deux modes

**Strict est le mode de mesure. Blind est un mode de reconnaissance.**

En mode strict, un écouteur `warden listen` répond dans la zone cible. Un RST
ne peut alors venir que du filtrage, et le verdict est net. C'est le seul mode
dont les résultats sont exploitables comme preuve.

En mode blind, sans écouteur, un RST reste ambigu et produit un constat
`review`. Utile pour une première reconnaissance, insuffisant pour conclure.
Sur un pare-feu permissif avec des ports sans service, le bruit devient
important : lors de la validation sur lab réel, 6 constats `review` sur 19
contrôles, aucun n'indiquant un problème.

### La confiance ne se déclare pas, elle se prouve

Le drapeau `-listener` est une demande, pas une affirmation acceptée. La sonde
envoie un défi aléatoire à chaque écouteur, qui répond par un HMAC-SHA256. Le
secret ne circule jamais. La réponse vaut pour un seul défi, une seule adresse et
un seul port, donc une réponse enregistrée ou relayée depuis une autre machine
est refusée. Le mode strict ne s'applique qu'aux zones où un écouteur s'est
prouvé.

Un opérateur qui oublie de lancer l'écouteur dans une zone n'obtient pas des
`pass` immérités : il obtient des `review`, plus un constat explicite signalant
la zone non confirmée. Cette protection existe parce que le cas s'est produit
en conditions réelles, et que les verdicts affichés étaient alors de la
confiance, pas de la mesure.

Limite assumée : si tous les ports d'une zone sont correctement bloqués, aucune
preuve ne peut remonter et la confirmation est impossible par construction.
La zone reste en blind, ce qui est le comportement honnête.

Corollaire opérationnel : sur OPNsense, préférez `block` (drop silencieux) à
`reject` sur les règles inter-zones. C'est meilleur pour la sécurité et ça
rend les mesures non ambiguës.

## Sécurité de l'outil

`docs/THREAT_MODEL.md` décrit ce qu'un attaquant présent dans une zone peut
tenter contre Warden, ce qui l'en empêche et les limites assumées. À lire avant
de laisser un écouteur en place ou de présenter un rapport comme preuve.

Pour signaler une faille en privé, voir [SECURITY.md](SECURITY.md).

## Format de rapport

Le JSON suit le schéma commun à la suite, décrit dans `docs/finding-schema.md`.
Des tests valident chaque rapport contre la référence, et Acta les agrège sans
adaptateur.

## Validation terrain

Première campagne sur infrastructure réelle, un lab à quatre zones construit
avec soin par son administrateur. Cinq défauts trouvés, zéro faux positif :

- règle `pass` résiduelle dans le pare-feu, exposant SMB, NetBIOS, RPC et SSH
  d'un contrôleur de domaine à la zone attaquant
- transit inter-zones autorisé par l'hyperviseur, contournant intégralement le
  pare-feu
- conflit d'adresse IP entre deux conteneurs
- règles de filtrage non persistantes au redémarrage
- cible applicative joignable et absente de la matrice, trouvée par `discover`

Aucun de ces défauts n'était visible sur un schéma d'architecture.

## Structure

```
cmd/warden          CLI
internal/matrix     chargement et validation de la matrice, expansion en contrôles
internal/probe      sondes réseau, bannières, classification des résultats
internal/verify     orchestration, verdicts, preflight
internal/discover   services joignables absents de la matrice
internal/locality   refus de mesurer depuis une machine hors de la zone source
internal/console    couleurs, barrières, tableaux et progression
internal/listen     écouteurs à placer dans les zones cibles
internal/pool       exécution bornée des sondes, plafonds communs
internal/finding    schéma de constat commun à la suite
configs             matrice d'exemple
docs                schéma de constat, modèle de menace, feuille de route
```
