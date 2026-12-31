# Proxys

Pool de sortie pour les scans, avec repli direct.

## Formats acceptes

- URL complete : `http://`, `https://`, `socks5://` ou `socks5h://`
- Forme courte `hote:port` : interpretee en SOCKS5
- Forme courte `hote:port:utilisateur:secret` : SOCKS5 authentifie

## API

| Methode | Chemin | Effet |
|---|---|---|
| GET | /api/v1/proxies | liste le pool |
| POST | /api/v1/proxies | ajoute `{"url","label"}` |
| DELETE | /api/v1/proxies/{id} | retire, 404 si absent |
| POST | /api/v1/proxies/{id}/test | teste la sortie, renvoie `ok` et la latence |

Les memes chemins existent sous `/api/` pour la session. Scope admin requis.

## Comportement

- collage par hote : un hote garde le meme proxy tant qu il fonctionne
- rotation vers un autre proxy sain en cas de nouvel essai
- connexion au proxy bornee a 3 s, sans tronquer les corps
- echec de connexion ou refus 407 : proxy ecarte 2 minutes, 1 heure pour un refus d authentification
- repli direct systematique, la couverture du scan est preservee
- rechargement immediat du pool a chaque ajout ou suppression

## Mesures

- proxy SOCKS5 sain : `ok`, 167 ms, IP de sortie renvoyee
- proxy qui pend : ecarte en 3 s, scan poursuivi en direct, 5 preuves conservees, total 0,38-0,56 s

## Limites

- pas de rotation par requete : le collage par hote est volontaire, pour ne pas changer d IP au milieu d une session
- un proxy lent degrade le premier scan, puis il est ecarte
- le pool est reconstruit a chaque rechargement, ce qui revalide tous les proxies

- les sources de sous-domaines (crt.sh, certspotter, hackertarget) ne passent jamais par le pool : le proxy ny apporte rien et consomme leur budget
- un blocage tient jusqu a expiration, meme si des requetes isolées reussissent ensuite, pour eviter le battement
