package sparkpostcheck_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
	"hydra/internal/sparkpostcheck"
)

func withServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	previous := sparkpostcheck.Endpoint
	sparkpostcheck.Endpoint = server.URL
	t.Cleanup(func() {
		sparkpostcheck.Endpoint = previous
		server.Close()
	})
}

func TestValidateActiveKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			t.Error("en-tête Authorization absent")
		}
		io.WriteString(w, "{\"results\":{\"company_name\":\"Exemple\",\"country_code\":\"FR\"}}")
	})
	result, err := sparkpostcheck.Validate(context.Background(), "0123456789abcdef0123456789abcdef0123456")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusValid || !strings.Contains(result.Scope, "Exemple") {
		t.Fatalf("clé active non reconnue: %+v", result)
	}
}

func TestValidateRejectedKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "{\"errors\":[{\"message\":\"Invalid API key\"}]}")
	})
	result, err := sparkpostcheck.Validate(context.Background(), "0123456789abcdef0123456789abcdef0123456")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || !strings.Contains(result.Reason, "Invalid API key") {
		t.Fatalf("refus non reconnu: %+v", result)
	}
}

func TestValidateShortKey(t *testing.T) {
	if _, err := sparkpostcheck.Validate(context.Background(), "court"); err == nil {
		t.Fatal("clé trop courte acceptée")
	}
}
