# Metriques par job

`GET /api/v1/scans/{id}/metrics` — scope `read`. 404 si le scan est inconnu ou appartient a un autre compte.

Renvoie les compteurs du job, sa duree et des taux derives, plus la ventilation de ses preuves par statut.

```
{"id":1023,"status":"completed","started_at":"...","finished_at":"...","duration_seconds":4.27,
 "counters":{"targets":1,"requests":20,"hits":5,"errors":0,"endpoints":2,"vecteurs":{...}},
 "rates":{"requests_per_second":4.68,"hits_per_1000_requests":250,"errors_per_1000_requests":0},
 "hits_by_status":{"valid":2,"invalid":1,"detected":2}}
```

`duration_seconds` court jusqu a maintenant si le scan tourne encore. Les taux valent 0 tant que la duree est nulle. `hits_per_1000_requests` mesure le rendement reel du job : un taux qui s effondre signale une cible pauvre ou un chemin inadapte.
