package aicheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
)

func TestValidateGroqRefus(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"Invalid API Key"}}`))
	}))
	defer serveur.Close()
	ancien := GroqEndpoint
	GroqEndpoint = serveur.URL
	defer func() { GroqEndpoint = ancien }()
	resultat, err := ValidateGroq(context.Background(), "gsk_"+strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	if resultat.Status != addons.StatusRejected || !strings.Contains(resultat.Reason, "Invalid API Key") {
		t.Fatalf("verdict inattendu: %+v", resultat)
	}
}

func TestValidateGeminiCleEnParametre(t *testing.T) {
	var vue string
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vue = r.URL.Query().Get("key")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"models":[{"name":"gemini-2.0-flash"}]}`))
	}))
	defer serveur.Close()
	ancien := GeminiEndpoint
	GeminiEndpoint = serveur.URL
	defer func() { GeminiEndpoint = ancien }()
	cle := "AIza" + strings.Repeat("b", 35)
	resultat, err := ValidateGemini(context.Background(), cle)
	if err != nil {
		t.Fatal(err)
	}
	if vue != cle {
		t.Fatalf("clé non transmise en paramètre: %q", vue)
	}
	if resultat.Status != addons.StatusValid {
		t.Fatalf("verdict inattendu: %+v", resultat)
	}
}

func TestValidateXaiPrefixeRefuse(t *testing.T) {
	if _, err := ValidateXAI(context.Background(), "sk-mauvais-prefixe-suffisamment-long"); err == nil {
		t.Fatal("préfixe non contrôlé")
	}
}

func TestValidateGeminiCleInvalide400(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT"}}`))
	}))
	defer serveur.Close()
	ancien := GeminiEndpoint
	GeminiEndpoint = serveur.URL
	defer func() { GeminiEndpoint = ancien }()
	resultat, err := ValidateGemini(context.Background(), "AIza"+strings.Repeat("c", 35))
	if err != nil {
		t.Fatal(err)
	}
	if resultat.Status != addons.StatusRejected || !strings.Contains(resultat.Reason, "API key not valid") {
		t.Fatalf("verdict inattendu: %+v", resultat)
	}
}
