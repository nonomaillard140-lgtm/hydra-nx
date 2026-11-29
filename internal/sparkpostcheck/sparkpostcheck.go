package sparkpostcheck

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
var Endpoint = "https://api.sparkpost.com"

var client = &http.Client{Timeout: 8 * time.Second}

type account struct {
	CompanyName string `json:"company_name"`
	CountryCode string `json:"country_code"`
}

type apiError struct {
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func call(ctx context.Context, path, key string) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, Endpoint+path, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Authorization", key)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	return raw, response.StatusCode, err
}

// Validate interroge le compte SparkPost. Seule la clé sort, vers SparkPost.
func Validate(ctx context.Context, key string) (addons.Result, error) {
	key = strings.TrimSpace(key)
	if len(key) < 30 {
		return addons.Result{}, fmt.Errorf("clé SparkPost non exploitable")
	}
	result := addons.Result{Action: "Révoquer la clé, vérifier les domaines d'envoi et les transmissions récentes", CheckedAt: time.Now().UTC()}
	raw, status, err := call(ctx, "/api/v1/account", key)
	if err != nil {
		return addons.Result{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		var api apiError
		_ = json.Unmarshal(raw, &api)
		result.Status = addons.StatusRejected
		motif := ""
		if len(api.Errors) > 0 {
			motif = strings.TrimSpace(api.Errors[0].Message)
		}
		if motif == "" {
			motif = fmt.Sprintf("clé refusée (HTTP %d sans détail)", status)
		}
		result.Reason = "SparkPost refuse la clé: " + motif
		return result, nil
	default:
		result.Status = addons.StatusReview
		result.Reason = fmt.Sprintf("réponse SparkPost inattendue HTTP %d", status)
		return result, nil
	}
	var payload struct {
		Results account `json:"results"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return addons.Result{}, err
	}
	result.Status = addons.StatusValid
	result.Reason = "clé active confirmée par SparkPost"
	result.Scope = strings.TrimSpace(payload.Results.CompanyName + " " + payload.Results.CountryCode)
	return result, nil
}
