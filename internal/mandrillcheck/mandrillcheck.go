package mandrillcheck

import (
	"bytes"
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
var Endpoint = "https://mandrillapp.com"

var client = &http.Client{Timeout: 8 * time.Second}

type account struct {
	Email      string `json:"email"`
	Username   string `json:"username"`
	Reputation int    `json:"reputation"`
}

type apiError struct {
	Name    string `json:"name"`
	Message string `json:"message"`
}

func call(ctx context.Context, path, key string) ([]byte, int, error) {
	body, err := json.Marshal(map[string]string{"key": key})
	if err != nil {
		return nil, 0, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, Endpoint+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	return raw, response.StatusCode, err
}

// Validate interroge le compte Mandrill. Seule la clé sort, vers Mandrill.
func Validate(ctx context.Context, key string) (addons.Result, error) {
	key = strings.TrimSpace(key)
	if len(key) < 20 {
		return addons.Result{}, fmt.Errorf("clé Mandrill non exploitable")
	}
	result := addons.Result{Action: "Révoquer la clé, vérifier les modèles et les envois récents", CheckedAt: time.Now().UTC()}
	raw, status, err := call(ctx, "/api/1.0/users/info.json", key)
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
			motif = strings.TrimSpace(api.Name)
		}
		if motif == "" {
			motif = fmt.Sprintf("clé refusée (HTTP %d sans détail)", status)
		}
		result.Reason = "Mandrill refuse la clé: " + motif
		return result, nil
	default:
		result.Status = addons.StatusReview
		result.Reason = fmt.Sprintf("réponse Mandrill inattendue HTTP %d", status)
		return result, nil
	}
	var who account
	if err := json.Unmarshal(raw, &who); err != nil {
		return addons.Result{}, err
	}
	result.Status = addons.StatusValid
	result.Reason = "clé active confirmée par Mandrill"
	result.Scope = strings.TrimSpace(who.Email + " " + who.Username)
	result.Quota = fmt.Sprintf("réputation %d", who.Reputation)
	return result, nil
}
