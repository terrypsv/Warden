<!-- Copyright (c) 2026 Terry PASSAVE. Tous droits réservés. -->
# Signaler une vulnérabilité

Merci de ne pas ouvrir d'issue publique pour une faille. Le signalement se fait
en privé, sur GitHub :

[Signaler une vulnérabilité](https://github.com/terrypsv/Warden/security/advisories/new)

## Ce qui aide

- la version, donnée par `warden version`, et le système
- les étapes pour reproduire, avec une matrice réduite au minimum
- ce qu'un attaquant obtient, et d'où il doit partir

Retirer des rapports et des matrices les adresses et les noms réels. Ne pas
joindre de secret de campagne.

## Ce qui compte comme une faille

- un verdict faux, surtout un flux annoncé bloqué alors qu'il passe
- un écouteur accepté sans connaître le secret
- une donnée reçue du réseau qui agit sur le terminal ou le rapport
- un secret ou un rapport lisible par un autre compte
- une publication ou un installeur qui accepte un fichier modifié

Les limites déjà connues sont dans [le modèle de menace](docs/THREAT_MODEL.md).

## Délais visés

Première réponse sous 7 jours. La correction est publiée avant les détails, et
la personne qui a signalé la faille est créditée si elle le souhaite.

## Versions suivies

Seule la dernière version publiée reçoit des corrections.

## Cadre

Ne tester que ses propres machines, ou celles pour lesquelles on a une
autorisation écrite.
