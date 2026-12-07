package scan

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"

	"hydra/internal/score"
	"hydra/internal/store"
)

// decouvrirVecteurs sonde les moyens de depot sans identifiant.
func (s *Scanner) decouvrirVecteurs(ctx context.Context, crack store.Crack, host string, base *url.URL) {
	if s.putDisponible(ctx, base) {
		s.enregistrerVecteur(ctx, crack, host, "put", "/", "PUT accepte sur la racine")
	}
}

// putDisponible ecrit un fichier temoin par PUT puis le retire.
func (s *Scanner) putDisponible(ctx context.Context, base *url.URL) bool {
	adresse := *base
	adresse.Path = fmt.Sprintf("/hydra-put-%d.txt", rand.Int63())
	adresse.RawPath = ""
	adresse.RawQuery = ""
	reponse, err := s.envoyerLimite(ctx, http.MethodPut, adresse.String(), []byte("hydra"), map[string]string{"Content-Type": "text/plain"}, 4096)
	if err != nil {
		return false
	}
	if reponse.Status < 200 || reponse.Status > 299 {
		return false
	}
	_, _ = s.envoyerLimite(ctx, http.MethodDelete, adresse.String(), nil, nil, 4096)
	return true
}

func (s *Scanner) enregistrerVecteur(ctx context.Context, crack store.Crack, host, vecteur, chemin, preuve string) {
	rating := score.Score("upload-endpoint", "upload", 1)
	hit, err := s.store.UpsertHit(ctx, store.Hit{
		CrackID: crack.ID, UserID: crack.UserID, Host: host, Path: chemin,
		Vuln: "upload-endpoint", Service: "upload", SecretRedacted: preuve,
		SecretHash: s.store.Fingerprint("vecteur\x00" + host + "\x00" + vecteur + chemin),
		Status:     "valid", Points: rating.Points, CashScore: rating.Priority,
		Method: vecteur + ":" + chemin,
	})
	if err != nil {
		return
	}
	if s.OnHit != nil {
		s.OnHit(hit)
	}
}
