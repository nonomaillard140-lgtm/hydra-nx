package aicheck_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
	"hydra/internal/aicheck"
)

func withServer(t *testing.T, target *string, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	previous := *target
	*target = server.URL
	t.Cleanup(func() {
		*target = previous
		server.Close()
	})
}

func TestOpenAIActiveKey(t *testing.T) {
	withServer(t, &aicheck.OpenAIEndpoint, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer sk-") {
			t.Errorf("porteur absent: %q", r.Header.Get("Authorization"))
		}
		io.WriteString(w, "{\"data\":[{\"id\":\"gpt-4o\"}]}")
	})
	result, err := aicheck.ValidateOpenAI(context.Background(), "sk-proj-0123456789abcdef0123456789")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusValid || !strings.Contains(result.Scope, "gpt-4o") {
		t.Fatalf("clé active non reconnue: %+v", result)
	}
}

func TestOpenAIRejectedKey(t *testing.T) {
	withServer(t, &aicheck.OpenAIEndpoint, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "{\"error\":{\"message\":\"Incorrect API key provided\"}}")
	})
	result, err := aicheck.ValidateOpenAI(context.Background(), "sk-proj-0123456789abcdef0123456789")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || !strings.Contains(result.Reason, "Incorrect API key") {
		t.Fatalf("refus non reconnu: %+v", result)
	}
}

func TestAnthropicRejectedKey(t *testing.T) {
	withServer(t, &aicheck.AnthropicEndpoint, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("anthropic-version") == "" {
			t.Error("en-tête de version absent")
		}
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "{\"error\":{\"message\":\"invalid x-api-key\"}}")
	})
	result, err := aicheck.ValidateAnthropic(context.Background(), "sk-ant-api03-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || !strings.Contains(result.Reason, "invalid x-api-key") {
		t.Fatalf("refus non reconnu: %+v", result)
	}
}

func TestAnthropicActiveKey(t *testing.T) {
	withServer(t, &aicheck.AnthropicEndpoint, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "{\"data\":[{\"id\":\"claude-sonnet\"}]}")
	})
	result, err := aicheck.ValidateAnthropic(context.Background(), "sk-ant-api03-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusValid || !strings.Contains(result.Scope, "claude-sonnet") {
		t.Fatalf("clé active non reconnue: %+v", result)
	}
}

func TestRejectsTestPrefix(t *testing.T) {
	if _, err := aicheck.ValidateOpenAI(context.Background(), "clef-12345678901234567890"); err == nil {
		t.Fatal("préfixe inconnu accepté")
	}
}
