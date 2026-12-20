// Package recheck revalide les preuves et tient leur statut a jour.
package recheck

import (
	"context"
	"log"
	"time"

	"hydra/internal/addons"
	"hydra/internal/store"
)

// Intervalle entre deux passes et duree de validite d'un statut.
const (
	Intervalle = 30 * time.Minute
	validite   = 7 * 24 * time.Hour
	lot        = 50
)

// Boucle revalide sans fin les preuves brutes et les preuves trop anciennes.
func Boucle(ctx context.Context, st *store.Store) {
	ticker := time.NewTicker(Intervalle)
	defer ticker.Stop()
	for {
		if err := Passe(ctx, st); err != nil {
			log.Printf("recheck: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Passe traite un lot de preuves a revalider.
func Passe(ctx context.Context, st *store.Store) error {
	preuves, err := st.HitsARevalider(ctx, lot, time.Now().UTC().Add(-validite))
	if err != nil {
		return err
	}
	registre := addons.NewRegistry()
	conclues := 0
	for _, preuve := range preuves {
		valeur, err := st.Decrypt(preuve.SecretEnc)
		if err != nil || valeur == "" {
			continue
		}
		result := registre.Validate(ctx, addons.Evidence{Service: preuve.Service, Redacted: preuve.SecretRedacted, Hash: preuve.SecretHash, Value: valeur})
		var statut string
		switch result.Status {
		case addons.StatusPlausible, addons.StatusValid, addons.StatusReview:
			statut = "valid"
		case addons.StatusRejected, addons.StatusInvalid:
			statut = "invalid"
		default:
			continue
		}
		_ = st.MarquerRecheck(ctx, preuve.ID, statut, time.Now().UTC())
		conclues++
	}
	if len(preuves) > 0 {
		log.Printf("recheck: %d preuves examinees, %d conclues", len(preuves), conclues)
	}
	return nil
}
