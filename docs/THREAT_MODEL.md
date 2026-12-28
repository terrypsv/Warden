<!-- Copyright (c) 2026 Terry PASSAVE. Tous droits réservés. -->
# Modèle de menace de Warden

Warden vérifie un cloisonnement réseau. Pour le faire, il ouvre des ports, il
sonde des machines et il écrit des rapports qui décrivent les trous trouvés.
Chacune de ces capacités peut aussi servir un attaquant. Ce document dit
lesquelles, ce qui est fait contre, et ce qui reste assumé.

## Ce qu'il faut protéger

1. **La justesse du verdict.** Un `pass` immérité est le pire résultat
   possible, parce que personne ne va vérifier derrière.
2. **Le rapport.** Il contient la liste des chemins ouverts entre les zones.
3. **Les machines où Warden tourne**, la sonde comme les écouteurs.

## Attaquants considérés

- **A1, une machine compromise dans une zone cible.** Elle voit passer les
  sondes, peut se connecter à l'écouteur et peut répondre à sa place.
- **A2, un autre compte sur la machine de la sonde.** Il cherche à lire les
  rapports.
- **A3, un service distant hostile.** Il choisit ce que Warden lit et affiche.

Un attaquant administrateur de la machine de la sonde, ou maître du pare-feu,
est hors périmètre. Il peut fausser n'importe quelle mesure.

## Surfaces

### L'écouteur, `warden listen`

Il ouvre des ports, sur toutes les interfaces par défaut. Avec un secret, il lit
une seule ligne de 33 octets au plus, n'accepte que de l'hexadécimal et répond.
Sans secret, il ne lit rien. Il ne garde aucun état.

| Abus | Mitigation |
|------|------------|
| Saturer la machine par des connexions | 16 connexions à la fois par port, 2 secondes chacune, 1024 ports au plus. Le reste attend dans le noyau. |
| Rendre un port muet en épuisant les descripteurs | L'écouteur réessaie au lieu d'abandonner le port. Un port abandonné répondrait par un RST, lu en mode strict comme une preuve de filtrage. |
| Repérer qu'une mesure est en cours | Assumé. L'annonce est en clair et identifie Warden. |

**L'écouteur oublié.** Un écouteur laissé actif répond aux mesures suivantes et
passe pour un service réel auprès de tout autre outil. Conduite recommandée :

- toujours lancer `warden listen` avec `-duration`
- créer un secret neuf par campagne, et le passer aussi à `discover`
- préciser `-addr` avec l'adresse de la zone mesurée quand la machine en a
  plusieurs

### La preuve d'un écouteur

L'écouteur annonce `WARDEN/2 <version>`. La sonde envoie un défi de 128 bits, il
répond par un HMAC-SHA256 du défi, de son adresse, de son port et de sa version.
Le secret est partagé avant la campagne et ne circule jamais.

| Abus par une machine de la zone cible (A1) | Mitigation |
|--------------------------------------------|------------|
| Imiter l'écouteur après l'avoir observé | Impossible sans le secret, une réponse ne vaut que pour son défi. |
| Relayer le défi à un écouteur légitime ailleurs | La réponse porte l'adresse et le port de cet écouteur, la sonde la refuse. |
| Annoncer une fausse version | La version fait partie de la réponse. |
| Chercher le secret hors ligne à partir d'une réponse | `warden secret` tire 256 bits, un secret de moins de 32 caractères est refusé. |
| Occuper un port avec des clients muets | 16 connexions à la fois par port, 2 secondes chacune. Au-delà, l'écouteur paraît absent et la zone reste en `review`. |
| Se cacher de `discover` avec une bannière copiée | Seul un écouteur prouvé, ou annoncé avec le jeton donné par l'opérateur, est écarté. |

**Limites assumées.**

- Une machine qui détient le secret peut tout prouver. Un écouteur compromis
  expose la campagne entière, d'où un secret neuf à chaque fois.
- Une machine capable d'usurper l'adresse de sonde peut relayer les échanges
  vers l'écouteur légitime de cette même adresse.
- Derrière une traduction d'adresse, l'écouteur ne voit pas l'adresse visée par
  la sonde et la preuve échoue. La zone reste en `review`.

**L'ancienne bannière**, `WARDEN/1 <jeton> <version>`, est en clair et se copie.
Elle ne donne le mode strict qu'avec `-trust-banner`, et le rapport le dit dans
`run.context.listener_proof`, qui vaut alors `banner` au lieu de `challenge`.

### Les données reçues du réseau

Une bannière distante est affichée et écrite dans le rapport. Envoyée brute à
un terminal, elle pourrait recolorer un verdict, effacer une ligne ou écrire
dans le presse-papiers (CWE-150).

Mitigation : 128 octets lus au plus, et tout caractère de contrôle,
bidirectionnel ou invisible est remplacé par sa forme écrite (`\x1b`,
`U+202E`) dès la lecture. La console et le JSON reçoivent la même version.

### Le rapport

`-out` écrit un fichier 0600 sous Linux et macOS, à côté puis renommé. Un
fichier déjà présent ne garde pas des droits plus larges, et une mesure
interrompue ne laisse pas de rapport tronqué.

Sous Windows, le fichier hérite des droits de son dossier. Écrire dans le
profil de l'utilisateur, pas dans un dossier partagé. La sortie console, elle,
suit les droits du fichier vers lequel on la redirige.

### Les verdicts

| Situation | Traitement |
|-----------|------------|
| Mesure interrompue par Ctrl+C ou SIGTERM | Aucun verdict, aucun rapport, code 130 |
| Aucune sonde n'aboutit | Code 2, jamais « conforme » |
| Une partie des sondes échoue | Statut `error`, compté et affiché |
| Machine mal placée ou présente dans plusieurs zones | Refus de mesurer |
| Cible sans aucun port ouvert, ni attestation | `review`, le silence ne prouve rien |
| Cible perdue pendant la mesure | `review` |
| Aucune route depuis la machine de la sonde | `error` |

**Limite assumée.** Une attestation (`attested`) vaut ce que vaut la parole de
l'opérateur. Elle est recopiée dans le rapport, avec la liste des zones
concernées dans `run.context.attested_zones`. Le signe de vie est pris avant ou
pendant la mesure, puis après. Une cible éteinte puis rallumée entre les deux ne
se voit pas.

### Le contournement, `-no-locality-check`

Il existe pour les bancs d'essai. Il retire la seule garde contre un rapport
faux mais crédible. Il l'annonce sur la sortie d'erreur, et le rapport JSON en
garde la trace dans `run.context.locality_check`, qui vaut alors `disabled`. Un
tel rapport ne fait pas foi.

### Le bruit de `discover`

Par défaut, `discover` ouvre une connexion TCP complète vers plus de cent
ports par zone, 64 à la fois. C'est la signature d'un balayage. Suricata ou
tout autre détecteur doit la voir, et son silence est en soi un constat.

- prévenir l'équipe de supervision, avec l'heure et l'adresse source
- viser une zone à la fois avec `-to`, réduire `-parallel` et `-ports`
- ne sonder que des réseaux pour lesquels on a une autorisation écrite

### La publication

Un binaire modifié avant d'arriver chez l'opérateur peut rendre n'importe quel
verdict.

| Abus | Mitigation |
|------|------------|
| Modifier un fichier en route | L'installeur vérifie l'empreinte SHA-256 avant usage. |
| Remplacer un fichier sur la page de la version, avec ses empreintes | La signature Sigstore ne vaut que pour le workflow de publication de ce dépôt. Elle se vérifie à la main, l'installeur ne le fait pas. |
| Glisser du code par un outil de la CI | Les outils tiers tournent dans un job sans droit de signer ni de publier. Le job qui signe n'exécute aucun code du dépôt. |
| Compiler autre chose que le code publié | La construction est reproductible, chacun peut refaire le binaire et comparer. |

**Limite assumée.** Qui prend le contrôle du compte GitHub peut publier une
version signée. La signature dit d'où vient le binaire, pas que le code est sain.

### Les entrées de l'opérateur

La matrice et les listes de ports sont fournies par l'opérateur, mais une
faute de frappe suffit à faire des dégâts. La matrice est limitée à 1 Mio et à
un seul document YAML, une exécution à 100 000 contrôles et 1024 sondes
simultanées. Au-delà, Warden refuse avant de sonder. Ces lecteurs sont soumis
au fuzzing en CI.
