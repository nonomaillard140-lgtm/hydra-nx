package scan

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"

	"hydra/internal/score"
	"hydra/internal/store"
	"hydra/internal/upload"
)

// decouvrirVecteurs sonde les moyens de depot sans identifiant.
func (s *Scanner) decouvrirVecteurs(ctx context.Context, crack store.Crack, host string, base *url.URL) {
	if s.putDisponible(ctx, base) {
		s.enregistrerVecteur(ctx, crack, host, "put", "/", "PUT accepte sur la racine")
	}
	s.decouvrirEndpoints(ctx, crack, host, base)
	if chemin := s.davDisponible(ctx, base); chemin != "" {
		s.enregistrerVecteur(ctx, crack, host, "dav", chemin, "WebDAV ouvert sur "+chemin)
	}
}

// davDisponible cherche une collection WebDAV ouverte et renvoie son chemin.
func (s *Scanner) davDisponible(ctx context.Context, base *url.URL) string {
	for _, chemin := range upload.DavChemins {
		adresse := base.Scheme + "://" + base.Host + chemin
		reponse, err := s.envoyerLimite(ctx, "PROPFIND", adresse, nil, map[string]string{"Depth": "0"}, 8192)
		if err != nil {
			continue
		}
		if reponse.Status == 207 {
			return chemin
		}
	}
	return ""
}

// decouvrirEndpoints sonde les gestionnaires de fichiers connus.
func (s *Scanner) decouvrirEndpoints(ctx context.Context, crack store.Crack, host string, base *url.URL) {
	for _, endpoint := range upload.Endpoints {
		adresse := base.Scheme + "://" + base.Host + endpoint.Chemin + "?" + endpoint.Requete
		reponse, err := s.envoyerLimite(ctx, http.MethodGet, adresse, nil, nil, 512*1024)
		if err != nil || reponse.Status < 200 || reponse.Status > 299 {
			continue
		}
		if !upload.Reconnaitre(endpoint, reponse.Body) {
			continue
		}
		s.enregistrerVecteur(ctx, crack, host, endpoint.Type, endpoint.Chemin, "gestionnaire "+endpoint.Type+" detecte")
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
