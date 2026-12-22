# Webhooks

Livraison signee des evenements vers une URL externe.

## Evenements

- `hit.created` : une preuve vient d etre creee
- `job.finished` : un scan est termine

## Routes

Toutes exigent une cle API portant `read` et `admin`.

| Methode | Route | Reponse |
| --- | --- | --- |
| GET | /api/v1/webhooks | 200, items avec id, url, events, secret, active |
| POST | /api/v1/webhooks | 201, secret |
| DELETE | /api/v1/webhooks/{id} | 204, purge les livraisons |
| PATCH | /api/v1/webhooks/{id} | 204, bascule le champ active |
| GET | /api/v1/webhooks/{id}/deliveries | 200, 50 dernieres livraisons |

## Creation

```
curl -X POST -H "Authorization: Bearer ts_live_..." -H "Content-Type: application/json" \
  -d '{"url":"https://mon-vps/hook","events":["hit.created"]}' \
  https://hydra.exemple/api/v1/webhooks
```

- `url` : schema http ou https obligatoire, hote obligatoire, sinon 400
- `events` : liste blanche, doublons retires ; absent ou vide = tous les evenements, valeur inconnue = 400
- PATCH prend {"active":true} ou {"active":false} ; sans le champ, 400. Un webhook desactive ne recoit plus rien, y compris les livraisons deja en file, et les reprend a la reactivation.
- plafond de 10 webhooks par compte, au-dela 409
- `DELETE` sur un identifiant inconnu = 404 ; le journal est aussi 404 si le webhook appartient a un autre compte
- le secret est renvoye a la creation et reste lisible dans la liste ; il est en hexadecimal sur 32 caracteres

## Format d envoi

```
POST https://mon-vps/hook
Content-Type: application/json
X-Tiger-Event: hit.created
X-Tiger-Delivery: 123
X-Tiger-Signature: sha256=<hex>

{"event":"hit.created","at":1796986345,"data":{ ...objet hit... }}
```

La signature est HMAC-SHA256 du corps brut avec le secret, prefixee `sha256=`. Comparer en temps constant, jamais avec `==` :

```
import hmac, hashlib
calc = "sha256=" + hmac.new(secret.encode(), corps, hashlib.sha256).hexdigest()
assert hmac.compare_digest(calc, entete)
```

`X-Tiger-Delivery` porte l identifiant de livraison : il sert de cle d idempotence.

## Reprises

5 tentatives : 5 s, 30 s, 2 min, 10 min, 1 h. Timeout de 10 s par envoi. Tout code inferieur a 300 vaut succes. Au-dela de la derniere tentative le statut passe a `failed`. Les livraisons terminees sont purgees apres 30 jours.

Repondre vite et vider le corps : un recepteur lent consomme des tentatives. Un code 4xx est reessaye comme un 5xx, sauf succes.

## Journal

`GET /api/v1/webhooks/{id}/deliveries` renvoie les 50 dernieres livraisons : statut, tentatives, code HTTP, prochaine tentative, date de creation.

## Securite

Verifier la signature avant toute action, puis dedupliquer sur `X-Tiger-Delivery` : une nouvelle tentative porte le meme identifiant, un rejeu ne doit pas produire deux effets.

Le secret ne transite que dans les en-tetes de vos propres reponses : ne le journalisez pas. Pour le changer, supprimez le webhook et recreez-le.
