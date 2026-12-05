package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"hydra/internal/mailer"
	"hydra/internal/store"
)

type cibleCampagne struct {
	ID   int64
	Lien string
}

// handleCreerCampagne lance un test d'inbox vers une adresse unique.
func (s *Server) handleCreerCampagne(w http.ResponseWriter, r *http.Request) {
	utilisateur := currentUser(r.Context())
	proprietaire := ownerID(utilisateur)
	var entree struct {
		Adresse     string  `json:"adresse"`
		Expediteur  string  `json:"expediteur"`
		Sujet       string  `json:"sujet"`
		Corps       string  `json:"corps"`
		Repetitions int     `json:"repetitions"`
		Hits        []int64 `json:"hits"`
	}
	if !decodeJSON(w, r, &entree) {
		return
	}
	entree.Adresse = strings.TrimSpace(entree.Adresse)
	entree.Expediteur = strings.TrimSpace(entree.Expediteur)
	if entree.Adresse == "" {
		entree.Adresse = s.store.StringSetting(r.Context(), "mailer_test_address", "")
	}
	if !strings.Contains(entree.Adresse, "@") {
		writeError(w, http.StatusBadRequest, "adresse de test invalide")
		return
	}
	if entree.Repetitions <= 0 {
		entree.Repetitions = 1
	}
	if entree.Repetitions > 20 {
		entree.Repetitions = 20
	}
	if entree.Sujet == "" {
		entree.Sujet = "test hydra"
	}
	if entree.Corps == "" {
		entree.Corps = "message de test"
	}
	hits, err := s.store.Hits(r.Context(), proprietaire, "php-mailer", "valid", "", 500)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	choisis := map[int64]bool{}
	for _, id := range entree.Hits {
		choisis[id] = true
	}
	var cibles []cibleCampagne
	for _, h := range hits {
		if h.Vuln != "mailer-php" || h.SecretRedacted == "" {
			continue
		}
		if len(choisis) > 0 && !choisis[h.ID] {
			continue
		}
		cibles = append(cibles, cibleCampagne{ID: h.ID, Lien: h.SecretRedacted})
	}
	if len(cibles) == 0 {
		writeError(w, http.StatusConflict, "aucun mailer déployé")
		return
	}
	if entree.Expediteur == "" {
		parties := strings.SplitN(cibles[0].Lien, "/", 4)
		if len(parties) >= 3 {
			entree.Expediteur = "hydra@" + parties[2]
		} else {
			entree.Expediteur = "hydra@localhost"
		}
	}
	total := len(cibles) * entree.Repetitions
	if total > 300 {
		writeError(w, http.StatusBadRequest, "campagne trop volumineuse, réduisez les répétitions")
		return
	}
	campagne, err := s.store.CreerCampagne(r.Context(), store.Campagne{UserID: utilisateur.ID, Adresse: entree.Adresse,
		Expediteur: entree.Expediteur, Sujet: entree.Sujet, Corps: entree.Corps, Repetitions: entree.Repetitions, Total: total})
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	_ = s.store.SetSetting(r.Context(), "mailer_test_address", entree.Adresse)
	contexte, annuler := context.WithCancel(context.Background())
	s.campagnes.Store(campagne.ID, annuler)
	go s.deroulerCampagne(contexte, campagne, cibles, utilisateur.ID)
	writeJSON(w, http.StatusCreated, campagne)
}

// deroulerCampagne enchaîne les envois sans bloquer la requête.
func (s *Server) deroulerCampagne(ctx context.Context, campagne store.Campagne, cibles []cibleCampagne, proprietaire int64) {
	defer s.campagnes.Delete(campagne.ID)
	for _, cible := range cibles {
		for i := 0; i < campagne.Repetitions; i++ {
			if ctx.Err() != nil {
				_ = s.store.StatutCampagne(context.Background(), campagne.ID, "arretee")
				return
			}
			_, err := mailer.Envoyer(ctx, cible.Lien, campagne.Expediteur, campagne.Adresse, campagne.Sujet, campagne.Corps)
			statut, detail := "sent", ""
			if err != nil {
				statut, detail = "error", cleanMessage(err)
			}
			_ = s.store.RecordCampagneEnvoi(context.Background(), store.Send{HitID: cible.ID, CampagneID: campagne.ID,
				UserID: proprietaire, Transport: "api", From: campagne.Expediteur, To: campagne.Adresse,
				Subject: campagne.Sujet, Status: statut, Error: detail})
			_ = s.store.CompterEnvoi(context.Background(), campagne.ID, err == nil)
			time.Sleep(250 * time.Millisecond)
		}
	}
	_ = s.store.StatutCampagne(context.Background(), campagne.ID, "terminee")
}

// handleCampagnes liste les campagnes de l'utilisateur.
func (s *Server) handleCampagnes(w http.ResponseWriter, r *http.Request) {
	campagnes, err := s.store.Campagnes(r.Context(), ownerID(currentUser(r.Context())))
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"campagnes": campagnes, "adresse_defaut": s.store.StringSetting(r.Context(), "mailer_test_address", "")})
}

// handleCampagne renvoie une campagne et ses envois.
func (s *Server) handleCampagne(w http.ResponseWriter, r *http.Request) {
	proprietaire := ownerID(currentUser(r.Context()))
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidID.Error())
		return
	}
	campagne, err := s.store.Campagne(r.Context(), id, proprietaire)
	if err != nil {
		writeError(w, http.StatusNotFound, "campagne introuvable")
		return
	}
	envois, err := s.store.EnvoisCampagne(r.Context(), id, proprietaire)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"campagne": campagne, "envois": envois})
}

// handleArreterCampagne interrompt une campagne en cours.
func (s *Server) handleArreterCampagne(w http.ResponseWriter, r *http.Request) {
	proprietaire := ownerID(currentUser(r.Context()))
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidID.Error())
		return
	}
	campagne, err := s.store.Campagne(r.Context(), id, proprietaire)
	if err != nil {
		writeError(w, http.StatusNotFound, "campagne introuvable")
		return
	}
	if valeur, ok := s.campagnes.Load(id); ok {
		if annuler, ok := valeur.(context.CancelFunc); ok {
			annuler()
		}
	}
	_ = s.store.StatutCampagne(r.Context(), campagne.ID, "arretee")
	writeJSON(w, http.StatusOK, map[string]any{"statut": "arretee"})
}
