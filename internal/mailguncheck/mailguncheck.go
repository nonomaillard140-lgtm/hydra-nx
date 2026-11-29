package mailguncheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"hydra/internal/addons"
)

// Endpoint reste variable pour permettre les tests hors ligne.
var Endpoint = "https://api.mailgun.net"

var client = &http.Client{Timeout: 8 * time.Second}

type domain struct {
	Name string `json:"name"`
}

type apiError struct {
	Message string `json:"message"`
}

func call(ctx context.Context, path, key string) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, Endpoint+path, nil)
	if err != nil {
		return nil, 0, err
	}
	request.SetBasicAuth("api", key)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	return raw, response.StatusCode, err
}

// Validate liste les domaines. Seule la clé sort, vers Mailgun.
func Validate(ctx context.Context, key string) (addons.Result, error) {
	key = strings.TrimSpace(key)
	if len(key) < 20 {
		return addons.Result{}, fmt.Errorf("clé Mailgun non exploitable")
	}
	result := addons.Result{Action: "Révoquer la clé, vérifier les journaux d'envoi et la liste des domaines", CheckedAt: time.Now().UTC()}
	raw, status, err := call(ctx, "/v3/domains?limit=5", key)
	if err != nil {
		return addons.Result{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		var api apiError
		_ = json.Unmarshal(raw, &api)
		result.Status = addons.StatusRejected
		motif := strings.TrimSpace(api.Message)
		if motif == "" {
			motif = fmt.Sprintf("identifiants refusés (HTTP %d sans détail)", status)
		}
		result.Reason = "Mailgun refuse la clé: " + motif
		return result, nil
	default:
		result.Status = addons.StatusReview
		result.Reason = fmt.Sprintf("réponse Mailgun inattendue HTTP %d", status)
		return result, nil
	}
	var payload struct {
		Items []domain `json:"items"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return addons.Result{}, err
	}
	result.Status = addons.StatusValid
	result.Reason = "clé active confirmée par Mailgun"
	if len(payload.Items) > 0 {
		result.Scope = fmt.Sprintf("%d domaine(s), premier: %s", len(payload.Items), payload.Items[0].Name)
	}
	return result, nil
}
