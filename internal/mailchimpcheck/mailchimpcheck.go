package mailchimpcheck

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

// Suffixe porte le domaine de centre de données, variable pour les tests.
var Suffixe = "https://%s.api.mailchimp.com/3.0/"

var client = &http.Client{Timeout: 8 * time.Second}

type apiError struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// Validate interroge la racine de l'API du centre de données de la clé.
func Validate(ctx context.Context, key string) (addons.Result, error) {
	key = strings.TrimSpace(key)
	parties := strings.SplitN(key, "-", 2)
	if len(parties) != 2 || !strings.HasPrefix(strings.ToLower(parties[1]), "us") || len(parties[0]) < 30 {
		return addons.Result{}, fmt.Errorf("clé Mailchimp non exploitable")
	}
	result := addons.Result{Action: "Révoquer la clé, vérifier les audiences et les campagnes récentes", CheckedAt: time.Now().UTC()}
	adresse := fmt.Sprintf(Suffixe, strings.ToLower(parties[1]))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, adresse, nil)
	if err != nil {
		return addons.Result{}, err
	}
	request.SetBasicAuth("hydra", key)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return addons.Result{}, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 32*1024))
	switch response.StatusCode {
	case http.StatusOK:
		result.Status = addons.StatusValid
		result.Reason = "clé active confirmée par Mailchimp"
		var compte struct {
			AccountName string `json:"account_name"`
			Email       string `json:"email"`
		}
		if json.Unmarshal(raw, &compte) == nil && compte.AccountName != "" {
			result.Scope = compte.AccountName
		}
		return result, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		var api apiError
		_ = json.Unmarshal(raw, &api)
		motif := strings.TrimSpace(api.Detail)
		if motif == "" {
			motif = strings.TrimSpace(api.Title)
		}
		if motif == "" {
			motif = fmt.Sprintf("clé refusée (HTTP %d sans détail)", response.StatusCode)
		}
		result.Status = addons.StatusRejected
		result.Reason = "Mailchimp refuse la clé: " + motif
		return result, nil
	}
	result.Status = addons.StatusReview
	result.Reason = fmt.Sprintf("réponse Mailchimp inattendue HTTP %d", response.StatusCode)
	return result, nil
}
