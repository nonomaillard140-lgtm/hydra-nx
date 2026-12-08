package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"

	"hydra/internal/api"
	"hydra/internal/auth"
	"hydra/internal/scan"
	"hydra/internal/store"
)

func serveurReglage(t *testing.T) (*http.Client, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	hash, _ := auth.HashPassword("reglage-passphrase")
	if _, err := st.CreateUser(ctx, "reglage@example.com", "reglage", hash, "admin"); err != nil {
		t.Fatal(err)
	}
	serveur := httptest.NewServer(api.NewServer(st, auth.NewService(st), scan.NewScheduler(st, 1, 2, 2), false).Router())
	t.Cleanup(serveur.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	corps := bytes.NewBufferString(`{"identity":"reglage","password":"reglage-passphrase","device_fingerprint":"appareil-reglage"}`)
	reponse, err := client.Post(serveur.URL+"/api/auth/login", "application/json", corps)
	if err != nil {
		t.Fatal(err)
	}
	reponse.Body.Close()
	if reponse.StatusCode != http.StatusOK {
		t.Fatalf("connexion: %d", reponse.StatusCode)
	}
	return client, serveur.URL
}

func reglagePost(t *testing.T, client *http.Client, url, corps string) int {
	t.Helper()
	demande, _ := http.NewRequest(http.MethodPost, url+"/api/settings/mailer", bytes.NewBufferString(corps))
	demande.Header.Set("Content-Type", "application/json")
	demande.Header.Set("X-Requested-With", "XMLHttpRequest")
	reponse, err := client.Do(demande)
	if err != nil {
		t.Fatal(err)
	}
	reponse.Body.Close()
	return reponse.StatusCode
}

func TestReglageAdresseMailer(t *testing.T) {
	client, url := serveurReglage(t)
	if code := reglagePost(t, client, url, `{"adresse":"pasunemail"}`); code != http.StatusBadRequest {
		t.Fatalf("adresse invalide acceptee: %d", code)
	}
	if code := reglagePost(t, client, url, `{"adresse":"banc@example.com"}`); code != http.StatusOK {
		t.Fatalf("adresse valide refusee: %d", code)
	}
	reponse, err := client.Get(url + "/api/settings/mailer")
	if err != nil {
		t.Fatal(err)
	}
	defer reponse.Body.Close()
	var charge map[string]string
	if err := json.NewDecoder(reponse.Body).Decode(&charge); err != nil {
		t.Fatal(err)
	}
	if charge["adresse"] != "banc@example.com" {
		t.Fatalf("adresse non conservee: %q", charge["adresse"])
	}
	if code := reglagePost(t, client, url, `{"adresse":""}`); code != http.StatusOK {
		t.Fatalf("effacement refuse: %d", code)
	}
	reponse2, err := client.Get(url + "/api/settings/mailer")
	if err != nil {
		t.Fatal(err)
	}
	defer reponse2.Body.Close()
	charge = nil
	_ = json.NewDecoder(reponse2.Body).Decode(&charge)
	if charge["adresse"] != "" {
		t.Fatalf("adresse non effacee: %q", charge["adresse"])
	}
}
