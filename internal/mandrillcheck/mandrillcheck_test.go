package mandrillcheck_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
	"hydra/internal/mandrillcheck"
)

func withServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	previous := mandrillcheck.Endpoint
	mandrillcheck.Endpoint = server.URL
	t.Cleanup(func() {
		mandrillcheck.Endpoint = previous
		server.Close()
	})
}

func TestValidateActiveKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["key"] == "" {
			t.Errorf("corps sans clé: %v", err)
		}
		io.WriteString(w, "{\"email\":\"compte@exemple.fr\",\"username\":\"exemple\",\"reputation\":92}")
	})
	result, err := mandrillcheck.Validate(context.Background(), "abcdefghijklmnopqrstu")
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
		io.WriteString(w, "{\"status\":\"error\",\"code\":-1,\"name\":\"Invalid_Key\",\"message\":\"Invalid API key\"}")
	})
	result, err := mandrillcheck.Validate(context.Background(), "abcdefghijklmnopqrstu")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || !strings.Contains(result.Reason, "Invalid API key") {
		t.Fatalf("refus non reconnu: %+v", result)
	}
}

func TestValidateShortKey(t *testing.T) {
	if _, err := mandrillcheck.Validate(context.Background(), "court"); err == nil {
		t.Fatal("clé trop courte acceptée")
	}
}
