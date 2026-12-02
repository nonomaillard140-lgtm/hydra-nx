package mailer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVerifier(t *testing.T) {
	bon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ERROR: missing"))
	}))
	defer bon.Close()
	if err := verifier(context.Background(), bon.URL); err != nil {
		t.Fatalf("script valide refusé: %v", err)
	}
	mauvais := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<!doctype html><html>page</html>"))
	}))
	defer mauvais.Close()
	if err := verifier(context.Background(), mauvais.URL); err == nil {
		t.Fatal("page ordinaire acceptée")
	}
}

func TestPreuvesIncompletes(t *testing.T) {
	if _, err := Deployer(context.Background(), "exemple.tld", Preuves{Hote: "a"}); err == nil || !strings.Contains(err.Error(), "incomplets") {
		t.Fatalf("erreur inattendue: %v", err)
	}
}
