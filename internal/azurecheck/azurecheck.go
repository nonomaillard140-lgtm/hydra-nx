package azurecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"hydra/internal/addons"
)

// Endpoint reste variable pour les tests hors ligne.
var Endpoint = "https://login.microsoftonline.com"

var client = &http.Client{Timeout: 8 * time.Second}

type jeton struct {
	Type string `json:"token_type"`
}

type erreur struct {
	Code   string `json:"error"`
	Detail string `json:"error_description"`
}

// Validate demande un jeton d'application pour le locataire indiqué.
func Validate(ctx context.Context, tenant, id, secret string) (addons.Result, error) {
	tenant, id, secret = strings.TrimSpace(tenant), strings.TrimSpace(id), strings.TrimSpace(secret)
	if tenant == "" || len(id) < 30 || len(secret) < 20 {
		return addons.Result{}, fmt.Errorf("identifiants Azure non exploitables")
	}
	result := addons.Result{Action: "Révoquer le secret, vérifier les rôles et les consentements accordés", CheckedAt: time.Now().UTC()}
	corps := url.Values{
		"client_id":     {id},
		"client_secret": {secret},
		"grant_type":    {"client_credentials"},
		"scope":         {"https://graph.microsoft.com/.default"},
	}
	adresse := Endpoint + "/" + url.PathEscape(tenant) + "/oauth2/v2.0/token"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, adresse, strings.NewReader(corps.Encode()))
	if err != nil {
		return addons.Result{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.Do(request)
	if err != nil {
		return addons.Result{}, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 32*1024))
	switch response.StatusCode {
	case http.StatusOK:
		var t jeton
		_ = json.Unmarshal(raw, &t)
		result.Status = addons.StatusValid
		result.Reason = "jeton d'application délivré par Azure"
		result.Scope = "locataire " + tenant + ", portée Graph"
		return result, nil
	case http.StatusUnauthorized, http.StatusBadRequest, http.StatusForbidden:
		var e erreur
		_ = json.Unmarshal(raw, &e)
		motif := strings.TrimSpace(e.Detail)
		if motif == "" {
			motif = strings.TrimSpace(e.Code)
		}
		if motif == "" {
			motif = fmt.Sprintf("identifiants refusés (HTTP %d sans détail)", response.StatusCode)
		}
		result.Status = addons.StatusRejected
		result.Reason = "Azure refuse les identifiants: " + motif
		return result, nil
	}
	result.Status = addons.StatusReview
	result.Reason = fmt.Sprintf("réponse Azure inattendue HTTP %d", response.StatusCode)
	return result, nil
}
