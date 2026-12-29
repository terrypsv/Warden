<!-- Copyright (c) 2026 Terry PASSAVE. Tous droits réservés. -->
# Architecture

Warden est un binaire unique, sans service ni base de données. Sa seule
dépendance est le lecteur YAML.

## Le trajet d'une mesure

1. `matrix` lit la matrice, la valide, et la développe en contrôles : un par
   zone cible, par famille d'adresses et par port.
2. `locality` compare les adresses de la machine aux zones, et refuse de
   continuer si elle est mal placée.
3. `verify` relève les ports témoins, puis confie les contrôles à `pool`, qui les
   exécute à plusieurs sans dépasser les plafonds.
4. `probe` ouvre chaque connexion, classe la réponse et, s'il y a un secret,
   met l'écouteur au défi de se prouver.
5. `verify` contrôle que les cibles sont toujours vivantes, puis rend un verdict
   par contrôle.
6. `finding` range les constats et écrit le rapport, `console` l'affiche.

`discover` suit le même trajet avec une liste de ports à la place de la matrice,
et ne garde que ce qui n'est pas déclaré.

## Les paquets

| Paquet | Rôle |
|--------|------|
| `cmd/warden` | Lit les options, enchaîne les étapes, choisit le code de sortie. |
| `internal/matrix` | Matrice, validation, développement en contrôles. |
| `internal/locality` | Refus de mesurer depuis une machine mal placée. |
| `internal/probe` | Une connexion, son classement, la preuve d'un écouteur. |
| `internal/pool` | Exécution bornée et plafonds communs. |
| `internal/verify` | Signe de vie des cibles et verdicts. |
| `internal/discover` | Services joignables absents de la matrice. |
| `internal/listen` | Écouteurs à placer dans les zones cibles. |
| `internal/finding` | Schéma de constat et écriture du rapport. |
| `internal/console` | Couleurs, tableaux, barrières et progression. |

Les paquets internes ne s'appellent que vers le bas : `verify` et `discover`
utilisent `matrix`, `probe` et `pool`, jamais l'inverse.

## Les choix qui structurent le code

- **Un doute n'est jamais un succès.** Ce qui n'est pas prouvé donne `review` ou
  `error`. Une mesure interrompue ne rend aucun verdict.
- **Le réseau est derrière une interface.** `probe.Prober` a une seule méthode.
  Les tests la remplacent, et un futur agent pourra la fournir sans toucher aux
  verdicts.
- **Chaque famille est une zone à part.** `zone/ipv6` a ses propres preuves.
- **Ce qui vient du réseau est neutralisé à la lecture**, dans `probe`. Le reste
  du programme peut l'afficher sans précaution.

## Ce qui vérifie le programme

| Contrôle | Où |
|----------|----|
| Tests unitaires et de bout en bout, sur six plateformes | `tests.yml` |
| Fuzzing des entrées, analyses de sécurité | `ci.yml` |
| Campagne complète sur quatre zones et un vrai pare-feu | `scripts/banc.sh` |
| Rapport validé contre le schéma de la suite | `cmd/warden/contract_test.go` |
| Binaires recompilés et comparés avant publication | `release.yml` |

Le format du rapport est dans [finding-schema.md](finding-schema.md), les risques
dans [THREAT_MODEL.md](THREAT_MODEL.md).
