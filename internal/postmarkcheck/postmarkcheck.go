package postmarkcheck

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
var Endpoint = "https://api.postmarkapp.com"

var client = &http.Client{Timeout: 8 * time.Second}

type server struct {
	Name string `json:"Name"`
	ID   int64  `json:"ID"`
}

type apiError struct {
	Code    int    `json:"ErrorCode"`
	Message string `json:"Message"`
}

func call(ctx context.Context, path, token string) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, Endpoint+path, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("X-Postmark-Server-Token", token)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	return raw, response.StatusCode, err
}

// Validate interroge le serveur Postmark. Seul le jeton sort, vers Postmark.
func Validate(ctx context.Context, token string) (addons.Result, error) {
	token = strings.TrimSpace(token)
	if len(token) < 20 {
		return addons.Result{}, fmt.Errorf("jeton Postmark non exploitable")
	}
	result := addons.Result{Action: "Révoquer le jeton serveur, vérifier les envois et les modèles", CheckedAt: time.Now().UTC()}
	raw, status, err := call(ctx, "/server", token)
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
			motif = fmt.Sprintf("jeton refusé (HTTP %d sans détail)", status)
		}
		result.Reason = "Postmark refuse le jeton: " + motif
		return result, nil
	default:
		result.Status = addons.StatusReview
		result.Reason = fmt.Sprintf("réponse Postmark inattendue HTTP %d", status)
		return result, nil
	}
	var who server
	if err := json.Unmarshal(raw, &who); err != nil {
		return addons.Result{}, err
	}
	result.Status = addons.StatusValid
	result.Reason = "jeton serveur actif confirmé par Postmark"
	result.Scope = strings.TrimSpace(fmt.Sprintf("%s (%d)", who.Name, who.ID))
	return result, nil
}
