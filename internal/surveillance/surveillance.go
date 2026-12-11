// Package surveillance re-teste periodiquement les mailers deposes.
package surveillance

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"hydra/internal/mailer"
	"hydra/internal/store"
)

// IntervalleDefaut separe deux passes de controle.
const IntervalleDefaut = 6 * time.Hour

// Boucle re-teste les mailers valides a intervalle regulier.
func Boucle(ctx context.Context, st *store.Store, intervalle time.Duration) {
	if intervalle <= 0 {
		intervalle = IntervalleDefaut
	}
	Verifier(ctx, st)
	ticker := time.NewTicker(intervalle)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			Verifier(ctx, st)
		}
	}
}

// Verifier re-teste chaque mailer valide et marque les liens muets.
func Verifier(ctx context.Context, st *store.Store) (vivants, morts int) {
	hits, err := st.Hits(ctx, 0, "php-mailer", "valid", "", 500)
	if err != nil {
		return 0, 0
	}
	client := &http.Client{Timeout: 15 * time.Second}
	for _, hit := range hits {
		if ctx.Err() != nil {
			return vivants, morts
		}
		if vivant(ctx, client, hit.SecretRedacted) {
			vivants++
			continue
		}
		morts++
		_ = st.SetHitStatus(ctx, hit.ID, 0, "dead")
		nettoyer(hit)
	}
	return vivants, morts
}

// nettoyer retire le fichier laisse par une preuve morte, quand le vecteur
// ne demande aucun identifiant.
func nettoyer(hit store.Hit) {
	vecteur, page, _ := strings.Cut(hit.Method, ":")
	adresse, err := url.Parse(hit.SecretRedacted)
	if err != nil || adresse.Path == "" {
		return
	}
	switch vecteur {
	case "put", "dav":
		mailer.SupprimerPUT(hit.Host, adresse.Path)
	case "elfinder", "kcfinder", "fckeditor":
		if page != "" {
			mailer.SupprimerEndpoint(hit.Host, page, adresse.Path, vecteur)
		}
	}
}

func vivant(ctx context.Context, client *http.Client, lien string) bool {
	for essai := 0; essai < 2; essai++ {
		demande, err := http.NewRequestWithContext(ctx, http.MethodGet, lien, nil)
		if err != nil {
			return false
		}
		reponse, err := client.Do(demande)
		if err != nil {
			continue
		}
		corps, _ := io.ReadAll(io.LimitReader(reponse.Body, 64*1024))
		reponse.Body.Close()
		if reponse.StatusCode == http.StatusOK {
			texte := strings.ToLower(string(corps))
			if strings.Contains(texte, "missing") || strings.Contains(texte, "sent") {
				return true
			}
		}
	}
	return false
}
