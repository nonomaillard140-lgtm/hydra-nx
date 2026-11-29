package stripecheck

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
var Endpoint = "https://api.stripe.com"

var client = &http.Client{Timeout: 8 * time.Second}

type account struct {
	ID      string `json:"id"`
	Country string `json:"country"`
}

type balance struct {
	Available []struct {
		Amount   int64  `json:"amount"`
		Currency string `json:"currency"`
	} `json:"available"`
}

type apiError struct {
	Error struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

func call(ctx context.Context, path, key string) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, Endpoint+path, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Authorization", "Bearer "+key)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	return raw, response.StatusCode, err
}

// Validate interroge le compte puis le solde. Seule la clé sort, vers Stripe.
func Validate(ctx context.Context, key string) (addons.Result, error) {
	if !strings.HasPrefix(key, "sk_live_") && !strings.HasPrefix(key, "rk_live_") {
		return addons.Result{}, fmt.Errorf("clé Stripe non exploitable en direct")
	}
	result := addons.Result{Action: "Révoquer la clé, vérifier les journaux et les virements récents", CheckedAt: time.Now().UTC()}
	raw, status, err := call(ctx, "/v1/account", key)
	if err != nil {
		return addons.Result{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized:
		var api apiError
		_ = json.Unmarshal(raw, &api)
		result.Status = addons.StatusRejected
		result.Reason = "Stripe refuse la clé: " + strings.TrimSpace(api.Error.Message)
		return result, nil
	default:
		result.Status = addons.StatusReview
		result.Reason = fmt.Sprintf("réponse Stripe inattendue HTTP %d", status)
		return result, nil
	}
	var who account
	if err := json.Unmarshal(raw, &who); err != nil {
		return addons.Result{}, err
	}
	result.Status = addons.StatusValid
	result.Scope = strings.TrimSpace(who.ID + " " + who.Country)
	result.Reason = "clé active confirmée par Stripe"
	if rawBalance, balanceStatus, err := call(ctx, "/v1/balance", key); err == nil && balanceStatus == http.StatusOK {
		var funds balance
		if json.Unmarshal(rawBalance, &funds) == nil && len(funds.Available) > 0 {
			result.Quota = fmt.Sprintf("%d %s disponibles", funds.Available[0].Amount, funds.Available[0].Currency)
		}
	}
	return result, nil
}
