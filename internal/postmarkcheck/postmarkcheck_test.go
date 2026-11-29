package postmarkcheck_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
	"hydra/internal/postmarkcheck"
)

func withServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	previous := postmarkcheck.Endpoint
	postmarkcheck.Endpoint = server.URL
	t.Cleanup(func() {
		postmarkcheck.Endpoint = previous
		server.Close()
	})
}

func TestValidateActiveToken(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Postmark-Server-Token") == "" {
			t.Error("en-tête de jeton absent")
		}
		io.WriteString(w, "{\"ID\":12345,\"Name\":\"Production\"}")
	})
	result, err := postmarkcheck.Validate(context.Background(), "8f1c2a34-5b6d-4e7f-8a9b-0c1d2e3f4a5b")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusValid || !strings.Contains(result.Scope, "Production") {
		t.Fatalf("jeton actif non reconnu: %+v", result)
	}
}

func TestValidateRejectedToken(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "{\"ErrorCode\":10,\"Message\":\"Invalid or missing API token\"}")
	})
	result, err := postmarkcheck.Validate(context.Background(), "8f1c2a34-5b6d-4e7f-8a9b-0c1d2e3f4a5b")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || !strings.Contains(result.Reason, "Invalid or missing") {
		t.Fatalf("refus non reconnu: %+v", result)
	}
}

func TestValidateShortToken(t *testing.T) {
	if _, err := postmarkcheck.Validate(context.Background(), "court"); err == nil {
		t.Fatal("jeton trop court accepté")
	}
}
