package api

import (
	"net/http"
	"strconv"
)

func reglageInt(r *http.Request, cle string, defaut int) int {
	valeur, err := strconv.Atoi(r.URL.Query().Get(cle))
	if err != nil || valeur <= 0 {
		return defaut
	}
	return valeur
}

// handleV1Reglages expose les reglages de debit courants.
func (s *Server) handleV1Reglages(w http.ResponseWriter, r *http.Request) {
	lire := func(cle string, defaut int) int {
		valeur, err := strconv.Atoi(s.store.StringSetting(r.Context(), cle, strconv.Itoa(defaut)))
		if err != nil || valeur <= 0 {
			return defaut
		}
		return valeur
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"concurrency":      s.scheduler.Workers(),
		"host_limit":       s.scheduler.LimiteHote(),
		"target_workers":   lire("target_workers", 8),
		"timeout_seconds":  lire("timeout_seconds", 12),
		"restart_required": false,
	})
}

// handleV1Regler applique de nouveaux reglages de debit.
func (s *Server) handleV1Regler(w http.ResponseWriter, r *http.Request) {
	var demande struct {
		Concurrency    *int `json:"concurrency"`
		HostLimit      *int `json:"host_limit"`
		TargetWorkers  *int `json:"target_workers"`
		TimeoutSeconds *int `json:"timeout_seconds"`
	}
	if !decodeJSON(w, r, &demande) {
		return
	}
	controle := func(nom string, valeur *int, min, max int) bool {
		if valeur == nil {
			return true
		}
		if *valeur < min || *valeur > max {
			writeError(w, http.StatusBadRequest, nom+" hors bornes ("+strconv.Itoa(min)+" a "+strconv.Itoa(max)+")")
			return false
		}
		return true
	}
	if !controle("concurrency", demande.Concurrency, 1, 64) {
		return
	}
	if !controle("host_limit", demande.HostLimit, 1, 32) {
		return
	}
	if !controle("target_workers", demande.TargetWorkers, 1, 64) {
		return
	}
	if !controle("timeout_seconds", demande.TimeoutSeconds, 2, 60) {
		return
	}
	ctx := r.Context()
	if demande.TargetWorkers != nil {
		_ = s.store.SetSetting(ctx, "target_workers", strconv.Itoa(*demande.TargetWorkers))
	}
	if demande.TimeoutSeconds != nil {
		_ = s.store.SetSetting(ctx, "timeout_seconds", strconv.Itoa(*demande.TimeoutSeconds))
	}
	workers, limite := 0, 0
	if demande.Concurrency != nil {
		workers = *demande.Concurrency
		_ = s.store.SetSetting(ctx, "concurrency", strconv.Itoa(workers))
	}
	if demande.HostLimit != nil {
		limite = *demande.HostLimit
		_ = s.store.SetSetting(ctx, "host_limit", strconv.Itoa(limite))
	}
	s.scheduler.Regler(workers, limite)
	writeJSON(w, http.StatusOK, map[string]any{
		"concurrency":      s.scheduler.Workers(),
		"host_limit":       s.scheduler.LimiteHote(),
		"restart_required": demande.TimeoutSeconds != nil,
	})
}
