package api

import (
	"encoding/json"
	"math"
	"net/http"
	"time"
)

func arrondi(v float64, decimales int) float64 {
	facteur := math.Pow(10, float64(decimales))
	return math.Round(v*facteur) / facteur
}

func pourMille(partie, total int) float64 {
	if total <= 0 {
		return 0
	}
	return float64(partie) * 1000 / float64(total)
}

// handleMetriquesScan expose compteurs, duree et taux d un scan.
func (s *Server) handleMetriquesScan(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidID.Error())
		return
	}
	proprietaire := ownerID(currentUser(r.Context()))
	scan, err := s.store.CrackByID(r.Context(), id, proprietaire)
	if err != nil {
		writeError(w, http.StatusNotFound, "scan introuvable")
		return
	}
	var compteurs struct {
		Targets   int              `json:"targets"`
		Repos     int              `json:"repos"`
		Files     int              `json:"files"`
		Requests  int              `json:"requests"`
		Divergent int              `json:"divergent"`
		Hits      int              `json:"hits"`
		Endpoints int              `json:"endpoints"`
		Errors    int              `json:"errors"`
		Vecteurs  map[string]any   `json:"vecteurs"`
		Phases    map[string]int64 `json:"phases_ms"`
	}
	if scan.StatsJSON != "" {
		_ = json.Unmarshal([]byte(scan.StatsJSON), &compteurs)
	}
	var duree float64
	if scan.StartedAt != nil {
		fin := time.Now().UTC()
		if scan.FinishedAt != nil {
			fin = *scan.FinishedAt
		}
		duree = fin.Sub(*scan.StartedAt).Seconds()
	}
	parStatut, err := s.store.HitsParStatut(r.Context(), id, proprietaire)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	taux := func(n int) float64 {
		if duree <= 0 {
			return 0
		}
		return float64(n) / duree
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": scan.ID, "status": scan.Status,
		"started_at": scan.StartedAt, "finished_at": scan.FinishedAt,
		"duration_seconds": arrondi(duree, 2),
		"counters":         compteurs,
		"rates": map[string]float64{
			"requests_per_second":      arrondi(taux(compteurs.Requests), 2),
			"hits_per_1000_requests":   arrondi(pourMille(compteurs.Hits, compteurs.Requests), 1),
			"errors_per_1000_requests": arrondi(pourMille(compteurs.Errors, compteurs.Requests), 1),
		},
		"hits_by_status": parStatut,
	})
}
