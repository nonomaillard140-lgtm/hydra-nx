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

## Decouverte de sous-domaines (crt.sh)

Constat : `etendre` appelait crt.sh avant le passage en `running`, sans budget propre et avec le client a 17 s de timeout. Mesures directes : 23,6 s puis 40,2 s, un 502 au passage, et des scans a 18-40 s de latence alors que le scan lui-meme tient sous la seconde.

Corrections :

- passage en `running` et ecriture de `started_at` avant l enumeration, chrono `phases_ms.sousdomaines`
- budget synchrone de 1,2 s et client HTTP dedie sans timeout global
- cache memoire par domaine, TTL 10 minutes, partage entre scans
- rafraichissement en tache de fond (single-flight, 75 s) quand le budget synchrone expire
- trois sources interrogees en parallele et fusionnees : crt.sh, certspotter, hackertarget
- resolution DNS des candidats en parallele, 8 de front

Resultats (liste 3, 5 preuves invariantes) : premier scan d un domaine 2,3-3,3 s, scans suivants 0,85-1,9 s avec `sousdomaines` a 0 ms. Avant : 18 a 40 s.

Sur cache chaud, le compteur `requests` passe de 22 a 19 : les sources ne sont plus appelees.

## Sondes de vecteurs et jsIntel

Constat : `decouverte` pesait 1 044 ms et `jsIntel` 400-900 ms. La premiere lancait cinq sondes en parallele puis attendait, avant d enchainer gestionnaires et exploration en serie ; la seconde recuperait les scripts un par un.

Corrections :

- gestionnaires et exploration joints au groupe parallele
- jetons Nextcloud testes en parallele et pipeline de la sonde nuage (accueil des qu une instance repond)
- PROPFIND WebDAV lances en parallele, decision dans l ordre des chemins
- fetch des scripts et des source maps JS en parallele, decisions dans l ordre d origine

Resultats : `decouverte` 1 044 -> 368-437 ms, `sonde_dav` 367 -> 130 ms, `js` 400-900 -> 200-340 ms, total 0,80-1,15 -> 0,38-0,52 s. Les 5 preuves restent invariantes.

Note : hackertarget est gratuit a ~50 appels par jour, il est donc reserve au rafraichissement de fond. Le chemin synchrone n interroge que crt.sh et certspotter.

## Bornage de jsIntel

Constat : un profil de huit scans a montre un scan a 5,58 s ou toutes les phases attendaient ~5,1 s. Cause : `jsIntel` lancait un goroutine par script sans borne et saturait `host_limit` (8), affamant les autres sondes.

Correction : semaphore a 4 pour les scripts et 4 pour les source maps. Le fetch reste parallele, sans monopole du limiteur par hote.

Profil apres correction (8 scans, cache chaud) : medianes decouverte 374, nuage 373, js 351 ms, maximums 470/469/398, total 0,39-0,65 s, 5 preuves et 19 requetes invariantes. Les trois postes restants tournent en parallele et sont au plancher d un aller-retour.

## Partage de la page d accueil

Constat : `jsIntel` et `decouvrirFormulaires` recuperaient tous les deux `/`, soit deux allers-retours pour la meme ressource.

Correction : une `pagePartagee` a `sync.Once`, declenchee par le premier demandeur, sert les deux phases. Aucune serialisation ajoutee, une requete supprimee.

Resultat : `sonde_exploration` 219 -> 152-176 ms. `requests` reste a 19 car la decouverte ne comptait deja pas ses requetes dans les stats.

Limite connue : un scan sur huit environ subit une requete cible a ~5 s, qui bloque les huit creneaux du limiteur et fait culminer toutes les phases vers 5,1 s (total 5,4 s). Sans cette requete, le total reste a 0,39-0,69 s. Piste non retenue a ce stade : borner chaque script a 4 s, au prix de la couverture des scripts tres lents.

## Plafond de 4 s par script JS

Le pic a 5 s venait d un script qui tenait un creneau du limiteur. Chaque fetch de script et de source map est desormais borne a 4 s (contexte dedie), le reste de la phase gardant son budget.

A/B en fenetre identique, 24 scans de chaque cote :

- sans plafond : js mediane 441 ms, max 839, decouverte 594, total 0,44-0,95 s
- avec plafond : js mediane 307 ms, max 496, decouverte 417, total 0,33-0,70 s

Les phases voisines baissent aussi (file du limiteur), les 5 preuves restent invariantes. Cout : un script de plus de 4 s est abandonne.

## Plafond de 4 s par script JS

Le pic a 5 s venait d un script qui tenait un creneau du limiteur. Chaque fetch de script et de source map est desormais borne a 4 s (contexte dedie), le reste de la phase gardant son budget.

A/B en fenetre identique, 24 scans de chaque cote :

- sans plafond : js mediane 441 ms, max 839, decouverte 594, total 0,44-0,95 s
- avec plafond : js mediane 307 ms, max 496, decouverte 417, total 0,33-0,70 s

Les phases voisines baissent aussi (file du limiteur), les 5 preuves restent invariantes. Cout : un script de plus de 4 s est abandonne.

## A/B host_limit : 8 contre 16

Fenetre identique, 24 scans par valeur, plafond js actif. 16 est perdant partout : decouverte 448 contre 389, js 308 contre 274, pma 211 contre 191, et les maximums doublent (879 contre 494, 593 contre 404).

Conclusion : host_limit reste a 8 sur cette machine (4 coeurs). Au-dela, la file du limiteur s allonge sans debit supplementaire et la variance explose.
