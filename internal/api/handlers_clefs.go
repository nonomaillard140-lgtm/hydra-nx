package api

import (
	"net/http"
	"net/url"
	"strings"

	"hydra/internal/store"
	"time"

	"hydra/internal/discover"
)

// handleCreerCle cree une cle d'API pour l'utilisateur courant.
func (s *Server) handleCreerCle(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if !decodeJSON(w, r, &request) {
		return
	}
	if len(request.Scopes) == 0 {
		request.Scopes = []string{"read"}
	}
	for _, scope := range request.Scopes {
		if scope != "read" && scope != "scan" && scope != "admin" {
			writeError(w, http.StatusBadRequest, "scope inconnu: "+scope)
			return
		}
	}
	utilisateur := currentUser(r.Context())
	clair, err := s.store.CreerCle(r.Context(), utilisateur.ID, request.Name, request.Scopes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"cle": clair, "scopes": request.Scopes})
}

// handleCles liste les cles de l'utilisateur courant.
func (s *Server) handleCles(w http.ResponseWriter, r *http.Request) {
	cles, err := s.store.Cles(r.Context(), currentUser(r.Context()).ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusOK, cles)
}

// handleRevoquerCle revoque une cle.
func (s *Server) handleRevoquerCle(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidID.Error())
		return
	}
	if err := s.store.RevoquerCle(r.Context(), id, currentUser(r.Context()).ID); err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleV1Me renvoie l'identite portee par la cle.
func (s *Server) handleV1Me(w http.ResponseWriter, r *http.Request) {
	utilisateur := currentUser(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"id": utilisateur.ID, "username": utilisateur.Username, "role": utilisateur.Role})
}

// handleV1Stats renvoie les compteurs globaux.
func (s *Server) handleV1Stats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.Dashboard(r.Context(), currentUser(r.Context()).ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// handleV1Hits liste les preuves avec filtres simples.
func (s *Server) handleV1Hits(w http.ResponseWriter, r *http.Request) {
	preuves, err := s.store.Hits(r.Context(), currentUser(r.Context()).ID, r.URL.Query().Get("service"), r.URL.Query().Get("status"), r.URL.Query().Get("q"), 200)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": preuves})
}

// handleV1Cible cree une liste de cibles depuis des domaines.
func (s *Server) handleV1Cible(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Name    string   `json:"name"`
		Domains []string `json:"domains"`
		DryRun  bool     `json:"dry_run"`
	}
	if !decodeJSON(w, r, &request) {
		return
	}
	items, err := discover.MergeAndNormalize("L7", request.Domains)
	if err != nil {
		writeError(w, http.StatusBadRequest, cleanMessage(err))
		return
	}
	rejetes, _ := s.store.DomainesVus(r.Context(), items, time.Now().UTC().Add(-60*24*time.Hour))
	if len(rejetes) > 0 {
		exclus := map[string]bool{}
		for _, domaine := range rejetes {
			exclus[domaine] = true
		}
		garde := items[:0]
		for _, domaine := range items {
			if !exclus[domaine] {
				garde = append(garde, domaine)
			}
		}
		items = garde
	}
	if request.DryRun {
		writeJSON(w, http.StatusOK, map[string]any{"dry_run": true, "count": len(items), "rejected": rejetes})
		return
	}
	liste, err := s.store.CreateList(r.Context(), currentUser(r.Context()).ID, request.Name, "L7", items, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusCreated, liste)
}

func (s *Server) handleWebhooks(w http.ResponseWriter, r *http.Request) {
	liste, err := s.store.Webhooks(r.Context(), currentUser(r.Context()).ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": liste})
}

func (s *Server) handleCreerWebhook(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Url    string   `json:"url"`
		Events []string `json:"events"`
	}
	if !decodeJSON(w, r, &request) {
		return
	}
	lien, err := url.Parse(strings.TrimSpace(request.Url))
	if err != nil || lien.Host == "" || (lien.Scheme != "http" && lien.Scheme != "https") {
		writeError(w, http.StatusBadRequest, "url invalide, http ou https attendu")
		return
	}
	events := store.Uniques(request.Events)
	if len(events) == 0 {
		events = store.Evenements
	}
	for _, e := range events {
		if !store.EvenementConnu(e) {
			writeError(w, http.StatusBadRequest, "evenement inconnu: "+e)
			return
		}
	}
	utilisateur := currentUser(r.Context()).ID
	nombre, err := s.store.CompterWebhooks(r.Context(), utilisateur)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	if nombre >= 10 {
		writeError(w, http.StatusConflict, "limite de 10 webhooks atteinte")
		return
	}
	secret, err := s.store.CreerWebhook(r.Context(), utilisateur, lien.String(), events)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"secret": secret})
}

func (s *Server) handleSupprimerWebhook(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidID.Error())
		return
	}
	trouve, err := s.store.SupprimerWebhook(r.Context(), id, currentUser(r.Context()).ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	if !trouve {
		writeError(w, http.StatusNotFound, "webhook introuvable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleLivraisons(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidID.Error())
		return
	}
	utilisateur := currentUser(r.Context()).ID
	possede, err := s.store.PossedeWebhook(r.Context(), id, utilisateur)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	if !possede {
		writeError(w, http.StatusNotFound, "webhook introuvable")
		return
	}
	livraisons, err := s.store.Livraisons(r.Context(), id, utilisateur, 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": livraisons})
}

// handleModifierWebhook active ou desactive un webhook.
func (s *Server) handleModifierWebhook(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidID.Error())
		return
	}
	var request struct {
		Actif *bool `json:"active"`
	}
	if !decodeJSON(w, r, &request) {
		return
	}
	if request.Actif == nil {
		writeError(w, http.StatusBadRequest, "champ active requis")
		return
	}
	trouve, err := s.store.BasculerWebhook(r.Context(), id, currentUser(r.Context()).ID, *request.Actif)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	if !trouve {
		writeError(w, http.StatusNotFound, "webhook introuvable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
