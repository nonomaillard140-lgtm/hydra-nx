package mailchimpcheck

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
		if utilisateur, _, ok := r.BasicAuth(); !ok || utilisateur != "hydra" {
			t.Error("authentification basique absente")
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"title":"API Key Invalid","detail":"Your API key may be invalid."}`))
	}))
	defer serveur.Close()
	ancien := Suffixe
	Suffixe = serveur.URL + "/%s"
	defer func() { Suffixe = ancien }()
	cle := strings.Repeat("a", 32) + "-us14"
	resultat, err := Validate(context.Background(), cle)
	if err != nil {
		t.Fatal(err)
	}
	if resultat.Status != addons.StatusRejected || !strings.Contains(resultat.Reason, "may be invalid") {
		t.Fatalf("verdict inattendu: %+v", resultat)
	}
}

func TestCleMalFormee(t *testing.T) {
	if _, err := Validate(context.Background(), "sans-suffixe"); err == nil {
		t.Fatal("clé mal formée acceptée")
	}
}
