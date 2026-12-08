package api

import (
	"net/http"
	"net/mail"
	"strings"
)

// handleMailerSettings renvoie l'adresse de test utilisee par les envois.
func (s *Server) handleMailerSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"adresse": s.store.StringSetting(r.Context(), "mailer_test_address", "")})
}

// handleMailerSettingsSave enregistre l'adresse de test, vide pour l'effacer.
func (s *Server) handleMailerSettingsSave(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Adresse string `json:"adresse"`
	}
	if !decodeJSON(w, r, &request) {
		return
	}
	adresse := strings.TrimSpace(request.Adresse)
	if adresse != "" {
		analyse, err := mail.ParseAddress(adresse)
		if err != nil || analyse.Address != adresse {
			writeError(w, http.StatusBadRequest, "adresse email invalide")
			return
		}
	}
	if err := s.store.SetSetting(r.Context(), "mailer_test_address", adresse); err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	_ = s.store.Audit(r.Context(), currentUser(r.Context()).ID, "settings.mailer", adresse, "")
	writeJSON(w, http.StatusOK, map[string]string{"adresse": adresse})
}
