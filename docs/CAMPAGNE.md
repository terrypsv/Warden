<!-- Copyright (c) 2026 Terry PASSAVE. Tous droits réservés. -->
# Une campagne de bout en bout

Quatre zones, `usine`, `bureau`, `serveurs` et `coffre`, reliées par un pare-feu.
On mesure depuis `usine`. Les sorties viennent d'une vraie exécution, que
[`scripts/banc.sh`](../scripts/banc.sh) rejoue sous Linux sur un réseau jetable :

```bash
sudo bash scripts/banc.sh ./warden
```

## 1. Déclarer

```yaml
version: 1
default: deny
sweep_ports: [22, 445, 3389]

zones:
  - name: usine
    cidr: 10.91.1.0/24
    probe: 10.91.1.10
  - name: bureau
    cidr: 10.91.2.0/24
    probe: 10.91.2.10
    cidr6: fd91:2::/64
    probe6: fd91:2::10
  - name: serveurs
    cidr: 10.91.3.0/24
    probe: 10.91.3.10
    witness: 443
  - name: coffre
    cidr: 10.91.4.0/24
    probe: 10.91.4.10
    attested: allumé, vérifié sur la console

flows:
  - from: usine
    to: bureau
    proto: tcp
    ports: [443]
    action: allow
    comment: portail interne
  - from: usine
    to: serveurs
    proto: tcp
    ports: [443]
    action: allow
    comment: interface de gestion
```

Tout ce qui n'est pas écrit est interdit. `coffre` n'a aucun port joignable, donc
rien ne peut prouver qu'il est allumé : l'opérateur l'atteste.

```
$ warden validate -matrix zones.yaml
Matrice valide, 4 zones, 2 flux déclarés, tout le reste interdit
```

## 2. Placer les écouteurs

```bash
warden secret -out campagne.key
```

Copier `campagne.key` dans `bureau`, `serveurs` et `coffre`, puis y lancer :

```bash
warden listen -addr 0.0.0.0,:: -secret-file campagne.key -duration 10m
```

## 3. Vérifier avant de mesurer

```
$ warden preflight -matrix zones.yaml -from usine -secret-file campagne.key
3 zones prêtes sur 4 pour le mode strict depuis usine

  bureau       écouteur prouvé  tcp/443          version 1.8.0
  bureau/ipv6  écouteur prouvé  tcp/22           version 1.8.0
  coffre       non prouvé       3 ports essayés
  serveurs     écouteur prouvé  tcp/22           version 1.8.0
```

`coffre` est normal, tout y est bloqué. `bureau/ipv6` et `serveurs` répondent sur
le port 22, ce qui n'annonce rien de bon.

## 4. Mesurer

```
$ warden verify -matrix zones.yaml -from usine -listener -secret-file campagne.key -out rapport.json
4 fuites sur 15 passages depuis usine

usine --:-- bureau/ipv6   3 fuites sur 4, écouteur prouvé
  tcp/22    :  ouvert  interdit  critique  écouteur Warden
  tcp/445   :  ouvert  interdit  critique  écouteur Warden
  tcp/3389  :  ouvert  interdit  critique  écouteur Warden

usine --:-- serveurs   1 fuite sur 4, écouteur prouvé
  tcp/22  :  ouvert  interdit  critique  écouteur Warden

usine --|-- bureau   aucun écart sur 4, écouteur prouvé

usine --|-- coffre   aucun écart sur 3, cible attestée, écouteur non prouvé
```

Deux erreurs dans le pare-feu. SSH vers `serveurs` est resté ouvert, et
`bureau`, bien filtré en IPv4, est ouvert en entier en IPv6. Le code de sortie
est 3.

## 5. Chercher ce qui n'est pas déclaré

```
$ warden discover -matrix zones.yaml -from usine -to serveurs -ports 443,5432 -secret-file campagne.key
1 service hors registre depuis usine, 2 ports balayés par zone

usine --:-- serveurs
  tcp/443   :  écouteur Warden
  tcp/5432  :  hors registre
```

Une base de données répond, et personne ne l'avait écrite. Warden propose le
flux à ajouter, en `deny` : à l'opérateur de dire s'il est légitime.

## 6. Corriger, puis recommencer

Corriger le pare-feu ou la matrice, puis relancer `verify`. Une fois la campagne
finie, supprimer `campagne.key` partout.

Pour une mesure régulière, `-brief` tient en une ligne :

```bash
warden verify -matrix zones.yaml -from usine -brief
```
