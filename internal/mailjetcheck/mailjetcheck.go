package mailjetcheck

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
var Endpoint = "https://api.mailjet.com"

var client = &http.Client{Timeout: 8 * time.Second}

type account struct {
	Email  string `json:"Email"`
	Locale string `json:"Locale"`
}

type apiError struct {
	Code    string `json:"ErrorCode"`
	Message string `json:"ErrorMessage"`
}

func call(ctx context.Context, path, key, secret string) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, Endpoint+path, nil)
	if err != nil {
		return nil, 0, err
	}
	request.SetBasicAuth(key, secret)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	return raw, response.StatusCode, err
}

// Validate interroge le compte Mailjet. Seul le couple sort, vers Mailjet.
func Validate(ctx context.Context, key, secret string) (addons.Result, error) {
	key = strings.TrimSpace(key)
	secret = strings.TrimSpace(secret)
	if len(key) < 16 || len(secret) < 16 {
		return addons.Result{}, fmt.Errorf("couple Mailjet non exploitable")
	}
	result := addons.Result{Action: "Révoquer la paire, vérifier les journaux d'envoi et les statistiques récentes", CheckedAt: time.Now().UTC()}
	raw, status, err := call(ctx, "/v3/REST/user", key, secret)
	if err != nil {
		return addons.Result{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized:
		var api apiError
		_ = json.Unmarshal(raw, &api)
		result.Status = addons.StatusRejected
		motif := strings.TrimSpace(api.Message)
		if motif == "" {
			motif = "identifiants refusés (HTTP 401 sans détail)"
		}
		result.Reason = "Mailjet refuse la paire: " + motif
		return result, nil
	default:
		result.Status = addons.StatusReview
		result.Reason = fmt.Sprintf("réponse Mailjet inattendue HTTP %d", status)
		return result, nil
	}
	var payload struct {
		Data []account `json:"Data"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return addons.Result{}, err
	}
	result.Status = addons.StatusValid
	result.Reason = "paire active confirmée par Mailjet"
	if len(payload.Data) > 0 {
		result.Scope = strings.TrimSpace(payload.Data[0].Email + " " + payload.Data[0].Locale)
	}
	return result, nil
}
