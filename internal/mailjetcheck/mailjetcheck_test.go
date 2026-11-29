package mailjetcheck_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
	"hydra/internal/mailjetcheck"
)

func withServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	previous := mailjetcheck.Endpoint
	mailjetcheck.Endpoint = server.URL
	t.Cleanup(func() {
		mailjetcheck.Endpoint = previous
		server.Close()
	})
}

func TestValidateActivePair(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		user, secret, ok := r.BasicAuth()
		if !ok || len(user) < 16 || len(secret) < 16 {
			t.Errorf("authentification absente: %q %q", user, secret)
		}
		io.WriteString(w, "{\"Data\":[{\"Email\":\"compte@exemple.fr\",\"Locale\":\"fr_FR\"}]}")
	})
	result, err := mailjetcheck.Validate(context.Background(), "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusValid || !strings.Contains(result.Scope, "compte@exemple.fr") {
		t.Fatalf("paire active non reconnue: %+v", result)
	}
}

func TestValidateRejectedPair(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "{\"ErrorCode\":\"mj-0002\",\"ErrorMessage\":\"Unauthorized\"}")
	})
	result, err := mailjetcheck.Validate(context.Background(), "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || !strings.Contains(result.Reason, "Unauthorized") {
		t.Fatalf("refus non reconnu: %+v", result)
	}
}

func TestValidateShortPair(t *testing.T) {
	if _, err := mailjetcheck.Validate(context.Background(), "court", "court"); err == nil {
		t.Fatal("couple trop court accepté")
	}
}

func TestValidateRejectedWithoutBody(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	result, err := mailjetcheck.Validate(context.Background(), "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || strings.TrimSpace(result.Reason) == "" || strings.HasSuffix(result.Reason, ": ") {
		t.Fatalf("refus muet non traité: %+v", result)
	}
}
