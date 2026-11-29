package stripecheck_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
	"hydra/internal/stripecheck"
)

func withServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	previous := stripecheck.Endpoint
	stripecheck.Endpoint = server.URL
	t.Cleanup(func() {
		stripecheck.Endpoint = previous
		server.Close()
	})
}

func TestValidateActiveKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer sk_live_") {
			t.Errorf("porteur absent: %q", r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/v1/account":
			io.WriteString(w, "{\"id\":\"acct_1Lab\",\"country\":\"FR\"}")
		case "/v1/balance":
			io.WriteString(w, "{\"available\":[{\"amount\":4200,\"currency\":\"eur\"}]}")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	result, err := stripecheck.Validate(context.Background(), "sk_live_exemple1234567890")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusValid || !strings.Contains(result.Scope, "acct_1Lab") || !strings.Contains(result.Quota, "4200") {
		t.Fatalf("clé active non reconnue: %+v", result)
	}
}

func TestValidateRejectedKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "{\"error\":{\"type\":\"invalid_request_error\",\"message\":\"Invalid API Key provided\"}}")
	})
	result, err := stripecheck.Validate(context.Background(), "sk_live_revoquee")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || !strings.Contains(result.Reason, "Invalid API Key") {
		t.Fatalf("refus non reconnu: %+v", result)
	}
}

func TestValidateRejectsTestKey(t *testing.T) {
	if _, err := stripecheck.Validate(context.Background(), "sk_test_123"); err == nil {
		t.Fatal("clé de test acceptée en direct")
	}
}
