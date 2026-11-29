package brevocheck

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
var Endpoint = "https://api.brevo.com"

var client = &http.Client{Timeout: 8 * time.Second}

type account struct {
	Email       string `json:"email"`
	CompanyName string `json:"companyName"`
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func call(ctx context.Context, path, key string) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, Endpoint+path, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("api-key", key)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	return raw, response.StatusCode, err
}

// Validate interroge le compte Brevo. Seule la clé sort, vers Brevo.
func Validate(ctx context.Context, key string) (addons.Result, error) {
	key = strings.TrimSpace(key)
	if !strings.HasPrefix(key, "xkeysib-") || len(key) < 40 {
		return addons.Result{}, fmt.Errorf("clé Brevo non exploitable")
	}
	result := addons.Result{Action: "Révoquer la clé, vérifier les campagnes et les contacts créés", CheckedAt: time.Now().UTC()}
	raw, status, err := call(ctx, "/v3/account", key)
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
		result.Reason = "Brevo refuse la clé: " + motif
		return result, nil
	default:
		result.Status = addons.StatusReview
		result.Reason = fmt.Sprintf("réponse Brevo inattendue HTTP %d", status)
		return result, nil
	}
	var who account
	if err := json.Unmarshal(raw, &who); err != nil {
		return addons.Result{}, err
	}
	result.Status = addons.StatusValid
	result.Reason = "clé active confirmée par Brevo"
	result.Scope = strings.TrimSpace(who.Email + " " + who.CompanyName)
	return result, nil
}
