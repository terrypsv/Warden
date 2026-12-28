# Schéma de constat (v1.0)

Format commun aux outils de la suite. Acta, la couche d'audit, les lit sans
adaptateur, et sa documentation donne la liste des outils avec leurs préfixes.

[`constat-1.0.schema.json`](constat-1.0.schema.json) est la copie, à l'octet
près, de la référence de la suite. Un test la scelle par son empreinte, valide de
vrais rapports de Warden contre elle et compare un rapport complet à une version
figée. `acta valider <rapport>` fait le même contrôle sur un rapport reçu.

Règle de compatibilité : **ajouts uniquement**. Tout renommage, suppression ou
changement de sémantique d'un champ existant impose de passer la
`schema_version` à `2.0`.

## Enveloppe

```json
{
  "schema_version": "1.0",
  "tool":     { "name": "warden", "version": "1.7.2" },
  "run":      {
    "id": "9f2c1a4e7b8d0356",
    "started_at": "2026-07-30T09:12:44Z",
    "finished_at": "2026-07-30T09:12:51Z",
    "host": "kali",
    "context": { "source_zone": "red", "strict_zones": "lan" }
  },
  "findings": []
}
```

`run.context` est libre : chaque outil y met ce qui permet de rejouer la
mesure à l'identique.

## Constat

```json
{
  "id": "WRD-SEG-0007",
  "title": "Flux non déclaré joignable : red->lan:tcp/445",
  "description": "Flux absent de la matrice, évalué avec l'action par défaut.",
  "category": "network-segmentation",
  "severity": "critical",
  "status": "fail",
  "target": { "type": "flow", "identifier": "red->lan:tcp/445" },
  "expected": "deny",
  "observed": "open (service tiers)",
  "remediation": "Ajouter une règle de blocage explicite sur ce flux.",
  "declared": false,
  "evidence": [
    { "type": "probe", "data": "dst=10.10.10.50 proto=tcp port=445 outcome=open latency=3ms" }
  ],
  "references": [ { "framework": "MITRE ATT&CK", "id": "T1021" } ],
  "detected_at": "2026-07-30T09:12:47Z"
}
```

### Champs

| Champ | Obligatoire | Notes |
|-------|-------------|-------|
| `id` | oui | `WRD-SEG-` pour `verify`, `WRD-DSC-` pour `discover` |
| `title` | oui | résumé court |
| `category` | oui | `network-segmentation` pour `verify`, `service-discovery` pour `discover` |
| `severity` | oui | `critical`, `high`, `medium`, `low`, `info` |
| `status` | oui | `pass`, `fail`, `review`, `skipped`, `error` |
| `target` | non | `flow`, `zone` ou `service` chez Warden, qui le remplit toujours |
| `expected` / `observed` | recommandé | texte court, comparable d'un run à l'autre |
| `declared` | non | le flux est-il écrit dans la matrice. Absent sur une zone, `false` n'est jamais une valeur par défaut |
| `evidence` | non | `probe`, `banner` et `liveness`, le signe de vie de la cible |
| `references` | non | mapping vers un référentiel, fourni par l'opérateur, jamais inventé par l'outil |
| `detected_at` | oui | horodatage RFC 3339 avec fuseau |

### Sur `status`

`review` existe pour les observations réellement ambiguës, comme un RST qui
peut venir d'un port fermé ou d'un reject de pare-feu. Un outil de sécurité
qui tranche au hasard pour éviter une case "à vérifier" produit des faux
négatifs, ce qui est pire qu'un aveu d'ignorance.

Règle de sortie : seul `fail` doit faire échouer un pipeline. `review` mérite
une alerte, pas un blocage.

### Sur `references`

Les identifiants de référentiel viennent du fichier de configuration de
l'opérateur. Aucun outil de la suite ne devine un identifiant ANSSI ou MITRE :
une référence fausse dans un rapport d'audit est un problème de crédibilité,
pas un détail.

## Tri

`Finish()` ordonne les constats : statut (fail, review, error, skipped, pass),
puis gravité, puis identifiant. Deux exécutions sur le même environnement
produisent des rapports diffables.
