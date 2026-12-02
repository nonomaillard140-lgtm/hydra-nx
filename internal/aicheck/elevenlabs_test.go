package aicheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
)

func TestValidateElevenLabsEntete(t *testing.T) {
	var entete string
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entete = r.Header.Get("xi-api-key")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"detail":{"status":"invalid_api_key","message":"Invalid API key"}}`))
	}))
	defer serveur.Close()
	ancien := ElevenLabsEndpoint
	ElevenLabsEndpoint = serveur.URL
	defer func() { ElevenLabsEndpoint = ancien }()
	resultat, err := ValidateElevenLabs(context.Background(), "cle-de-test-suffisamment-longue")
	if err != nil {
		t.Fatal(err)
	}
	if entete != "cle-de-test-suffisamment-longue" {
		t.Fatalf("en-tête non transmis: %q", entete)
	}
	if resultat.Status != addons.StatusRejected || !strings.Contains(resultat.Reason, "Invalid API key") {
		t.Fatalf("verdict inattendu: %+v", resultat)
	}
}
