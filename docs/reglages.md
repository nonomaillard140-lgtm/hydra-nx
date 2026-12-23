# Reglages de debit

`GET /api/v1/settings` et `PATCH /api/v1/settings` — scope `admin`.

| Champ | Bornes | Effet |
| --- | --- | --- |
| concurrency | 1 a 64 | jobs lances en parallele, applique a chaud |
| host_limit | 1 a 32 | requetes simultanees par hote, applique a chaud |
| target_workers | 1 a 64 | hotes traites en parallele dans un job, lu a chaque job |
| timeout_seconds | 2 a 60 | delai par requete, **redemarrage requis** |

Un `PATCH` hors bornes renvoie 400 et n applique rien. La reponse porte `restart_required` a vrai quand le seul champ modifie est `timeout_seconds`.

Mesures sur ce lab, liste d un seul hote, 20 requetes : `host_limit 2` donne 3,15 req/s, `host_limit 8` donne 4,95 req/s, `host_limit 16` retombe a 4,6 req/s. Au-dela de 8 sur un hote unique, le gain disparait : le plafond devient la latence et le deroule sequentiel du scan, pas la limite.

### Mesure sur lot multi-hotes

Six hotes, 95 requetes, `host_limit 8`, `concurrency 16` :

| target_workers | duree | debit |
| --- | --- | --- |
| 1 | 79,85 s | 1,19 req/s |
| 6 | 37,84 s | 2,51 req/s |

Gain de 2,1x, sans erreur supplementaire ni preuve perdue. Pas de gain au-dela du nombre d hotes : le pool plafonne a un worker par hote. Quand tous les hotes pointent vers la meme machine, la limite par hote s additionne et le serveur devient le facteur limitant.

Les mêmes réglages sont accessibles dans Administration → Réglages globaux, avec les bornes mesurées affichées. Enregistrer depuis l écran applique aussi à chaud.
