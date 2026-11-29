package mailguncheck_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
	"hydra/internal/mailguncheck"
)

func withServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	previous := mailguncheck.Endpoint
	mailguncheck.Endpoint = server.URL
	t.Cleanup(func() {
		mailguncheck.Endpoint = previous
		server.Close()
	})
}

func TestValidateActiveKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		user, secret, ok := r.BasicAuth()
		if !ok || user != "api" || !strings.HasPrefix(secret, "key-") {
			t.Errorf("authentification incorrecte: %q %q", user, secret)
		}
		io.WriteString(w, "{\"items\":[{\"name\":\"exemple.fr\"}]}")
	})
	result, err := mailguncheck.Validate(context.Background(), "key-0123456789abcdef0123456789abcde")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusValid || !strings.Contains(result.Scope, "exemple.fr") {
		t.Fatalf("clé active non reconnue: %+v", result)
	}
}

func TestValidateRejectedKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "{\"message\":\"Forbidden\"}")
	})
	result, err := mailguncheck.Validate(context.Background(), "key-0123456789abcdef0123456789abcde")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || !strings.Contains(result.Reason, "Forbidden") {
		t.Fatalf("refus non reconnu: %+v", result)
	}
}

func TestValidateShortKey(t *testing.T) {
	if _, err := mailguncheck.Validate(context.Background(), "key-court"); err == nil {
		t.Fatal("clé trop courte acceptée")
	}
}
