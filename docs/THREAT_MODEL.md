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

Il ouvre des ports, sur toutes les interfaces par défaut. Il ne lit rien de ce
que le client envoie, ne garde aucun état et n'écrit que sa bannière.

| Abus | Mitigation |
|------|------------|
| Saturer la machine par des connexions | Une seule connexion traitée à la fois par port, écriture bornée à 2 secondes, 1024 ports au plus. Le reste attend dans le noyau. |
| Rendre un port muet en épuisant les descripteurs | L'écouteur réessaie au lieu d'abandonner le port. Un port abandonné répondrait par un RST, lu en mode strict comme une preuve de filtrage. |
| Repérer qu'une mesure est en cours | Assumé. La bannière est en clair et identifie Warden. |

**L'écouteur oublié.** Un écouteur laissé actif répond aux mesures suivantes et
passe pour un service réel auprès de tout autre outil. Conduite recommandée :

- toujours lancer `warden listen` avec `-duration`
- choisir un jeton neuf par campagne, et le passer aussi à `discover`
- préciser `-addr` avec l'adresse de la zone mesurée quand la machine en a
  plusieurs

### La bannière et le jeton

L'écouteur annonce `WARDEN/1 <jeton> <version>` à toute connexion. Le jeton est
un **identifiant de campagne, pas un secret ni une signature**. Quiconque
atteint l'écouteur peut le lire.

**Portée réelle de l'attaque.** A1 lit le jeton en se connectant à l'écouteur,
puis l'annonce depuis son propre service sur l'adresse de sonde. La zone passe
alors en mode strict sans écouteur légitime. Conséquences :

- un RST sur un flux interdit devient `pass` au lieu de `review`
- un RST sur un flux autorisé devient `fail` au lieu de `review`
- un port ouvert sur un flux interdit reste `fail`, une fuite observée ne peut
  donc pas être masquée de cette façon
- `discover` ignore le service qui porte la bannière, un service peut donc s'y
  cacher

A1 doit déjà répondre à l'adresse de sonde, donc contrôler cette machine ou
usurper son adresse. La comparaison du jeton en temps constant n'y change rien.

**Limite assumée.** Une preuve par défi et réponse, avec un secret jamais
transmis, fermerait ce point. En attendant, utiliser une machine de confiance
comme adresse de sonde, et relire les services marqués `écouteur Warden` dans
la sortie de `discover`.

`-token` passe en argument, il est donc visible dans la liste des processus.
Sans conséquence, puisque la bannière le publie déjà. Ne pas y mettre un mot de
passe réel.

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

### Les entrées de l'opérateur

La matrice et les listes de ports sont fournies par l'opérateur, mais une
faute de frappe suffit à faire des dégâts. La matrice est limitée à 1 Mio et à
un seul document YAML, une exécution à 100 000 contrôles et 1024 sondes
simultanées. Au-delà, Warden refuse avant de sonder. Ces lecteurs sont soumis
au fuzzing en CI.
