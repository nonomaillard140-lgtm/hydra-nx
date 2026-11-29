package brevocheck_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
	"hydra/internal/brevocheck"
)

func withServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	previous := brevocheck.Endpoint
	brevocheck.Endpoint = server.URL
	t.Cleanup(func() {
		brevocheck.Endpoint = previous
		server.Close()
	})
}

func TestValidateActiveKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("api-key"), "xkeysib-") {
			t.Errorf("en-tête api-key absent: %q", r.Header.Get("api-key"))
		}
		io.WriteString(w, "{\"email\":\"compte@exemple.fr\",\"companyName\":\"Exemple\"}")
	})
	result, err := brevocheck.Validate(context.Background(), "xkeysib-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusValid || !strings.Contains(result.Scope, "compte@exemple.fr") {
		t.Fatalf("clé active non reconnue: %+v", result)
	}
}

func TestValidateRejectedKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "{\"code\":\"unauthorized\",\"message\":\"Key not found\"}")
	})
	result, err := brevocheck.Validate(context.Background(), "xkeysib-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || !strings.Contains(result.Reason, "Key not found") {
		t.Fatalf("refus non reconnu: %+v", result)
	}
}

func TestValidateShortKey(t *testing.T) {
	if _, err := brevocheck.Validate(context.Background(), "xkeysib-court"); err == nil {
		t.Fatal("clé trop courte acceptée")
	}
}
