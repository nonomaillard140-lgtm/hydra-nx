# Performance du scan

Mesures sur ce lab, liste mono-hote, 20 requetes, `host_limit 8`, `concurrency 16`. Les phases sont chronometrees dans `stats_json.phases_ms` et lues via `GET /api/v1/scans/{id}/metrics`.

| Etat | duree totale | decouverte | nvca | variantes | preuves |
| --- | --- | --- | --- | --- | --- |
| sequentiel | 4,04 a 4,56 s | ~2 233 ms | ~723 ms | ~73 ms | 5 |
| variantes parallelisees | 2,85 s | ~1 300 ms | ~1 200 ms | ~40 ms | 5 |
| sondes de vecteurs et nvca parallelisees | 2,09 a 2,35 s | ~1 550 ms | ~130 ms | ~50 ms | 5 |

Regle appliquee : recuperer les requetes en parallele, decider ensuite dans l ordre d origine. L ordre de decision est preserve, donc les heuristiques qui dependent de l ordre voient la meme sequence qu avant, et le nombre de preuves ne bouge pas.

La phase `decouverte` reste la plus lourde : ce sont des sondes deja paralleles entre elles, et la plus lente (pma, plusieurs etapes de connexion) fixe la duree.
| gestionnaires parallelises | 1,32 a 1,47 s | ~870 ms | ~125 ms | ~100 ms | 5 |

Sondes mesurees separement apres parallelisation (ms) : adminer 354-564, nuage 368-506, dav 265-309, pma 163-285, exploration 141-269, put 73-93, gestionnaires 123-125. Le pole est desormais adminer et nuage, plus pma.
| phases concurrentes | 1,02 a 1,33 s | ~870 ms | ~125 ms | ~100 ms | 5 |

Derniere etape : `js`, `decouverte`, `variantes` et `nvca` partent ensemble apres la requete de reference. Le total ne vaut plus la somme des phases mais la plus lente d entre elles, soit environ 0,9 s de plancher.
| adminer parallelise | 1,00 a 1,33 s | ~150 ms (sonde) | ~125 ms | ~100 ms | 5 |
| prefixes nuage parallelises | 0,77 a 0,88 s | ~150 ms (adminer) | ~500 ms (nuage) | ~100 ms | 5 |
