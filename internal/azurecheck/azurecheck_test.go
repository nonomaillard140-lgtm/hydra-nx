package azurecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
)

func TestRefus(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("grant_type") != "client_credentials" {
			t.Error("type de subvention inattendu")
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}`))
	}))
	defer serveur.Close()
	ancien := Endpoint
	Endpoint = serveur.URL
	defer func() { Endpoint = ancien }()
	resultat, err := Validate(context.Background(), "locataire", strings.Repeat("i", 36), strings.Repeat("s", 40))
	if err != nil {
		t.Fatal(err)
	}
	if resultat.Status != addons.StatusRejected || !strings.Contains(resultat.Reason, "Invalid client secret") {
		t.Fatalf("verdict inattendu: %+v", resultat)
	}
}

func TestJetonDelivre(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"token_type":"Bearer"}`))
	}))
	defer serveur.Close()
	ancien := Endpoint
	Endpoint = serveur.URL
	defer func() { Endpoint = ancien }()
	resultat, err := Validate(context.Background(), "locataire", strings.Repeat("i", 36), strings.Repeat("s", 40))
	if err != nil || resultat.Status != addons.StatusValid {
		t.Fatalf("verdict inattendu: %+v %v", resultat, err)
	}
}
