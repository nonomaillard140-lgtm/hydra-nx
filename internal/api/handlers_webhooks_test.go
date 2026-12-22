package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hydra/internal/api"
	"hydra/internal/auth"
	"hydra/internal/scan"
	"hydra/internal/store"
)

func webhookEnv(t *testing.T) (string, *store.Store, int64) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, "w@example.com", "webhookeur", "x", "admin")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.NewServer(st, auth.NewService(st), scan.NewScheduler(st, 1, 2, 2), false).Router())
	t.Cleanup(srv.Close)
	return srv.URL, st, u.ID
}

func appelWebhook(t *testing.T, base, cle, methode, chemin, corps string) *http.Response {
	t.Helper()
	requete, _ := http.NewRequest(methode, base+chemin, bytes.NewBufferString(corps))
	requete.Header.Set("Authorization", "Bearer "+cle)
	requete.Header.Set("Content-Type", "application/json")
	reponse, err := http.DefaultClient.Do(requete)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reponse.Body.Close() })
	return reponse
}

func TestWebhookValidation(t *testing.T) {
	base, st, userID := webhookEnv(t)
	cle, err := st.CreerCle(context.Background(), userID, "t", []string{"read", "admin"})
	if err != nil {
		t.Fatal(err)
	}
	cas := []struct{ nom, corps string }{
		{"url vide", `{"url":""}`},
		{"schema ftp", `{"url":"ftp://x"}`},
		{"sans hote", `{"url":"http://"}`},
		{"evenement inconnu", `{"url":"http://127.0.0.1:1/x","events":["toto"]}`},
	}
	for _, c := range cas {
		if reponse := appelWebhook(t, base, cle, http.MethodPost, "/api/v1/webhooks", c.corps); reponse.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: code %d", c.nom, reponse.StatusCode)
		}
	}
}

func TestWebhookCreationEtSuppression(t *testing.T) {
	base, st, userID := webhookEnv(t)
	cle, err := st.CreerCle(context.Background(), userID, "t", []string{"read", "admin"})
	if err != nil {
		t.Fatal(err)
	}
	reponse := appelWebhook(t, base, cle, http.MethodPost, "/api/v1/webhooks", `{"url":"http://127.0.0.1:1/h","events":["hit.created","hit.created"]}`)
	if reponse.StatusCode != http.StatusCreated {
		t.Fatalf("creation: %d", reponse.StatusCode)
	}
	liste, err := st.Webhooks(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(liste) != 1 || len(liste[0].Events) != 1 || liste[0].Secret == "" || !liste[0].Active {
		t.Fatalf("webhook mal enregistre: %+v", liste)
	}
	if reponse := appelWebhook(t, base, cle, http.MethodDelete, "/api/v1/webhooks/999", ""); reponse.StatusCode != http.StatusNotFound {
		t.Fatalf("suppression inconnue: %d", reponse.StatusCode)
	}
	if reponse := appelWebhook(t, base, cle, http.MethodGet, "/api/v1/webhooks/999/deliveries", ""); reponse.StatusCode != http.StatusNotFound {
		t.Fatalf("journal inconnu: %d", reponse.StatusCode)
	}
	if reponse := appelWebhook(t, base, cle, http.MethodDelete, "/api/v1/webhooks/1", ""); reponse.StatusCode != http.StatusNoContent {
		t.Fatalf("suppression: %d", reponse.StatusCode)
	}
}

func TestWebhookPlafondEtCloisonnement(t *testing.T) {
	base, st, userID := webhookEnv(t)
	ctx := context.Background()
	cle, err := st.CreerCle(ctx, userID, "t", []string{"read", "admin"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if reponse := appelWebhook(t, base, cle, http.MethodPost, "/api/v1/webhooks", `{"url":"http://127.0.0.1:1/h"}`); reponse.StatusCode != http.StatusCreated {
			t.Fatalf("creation %d: %d", i, reponse.StatusCode)
		}
	}
	if reponse := appelWebhook(t, base, cle, http.MethodPost, "/api/v1/webhooks", `{"url":"http://127.0.0.1:1/h"}`); reponse.StatusCode != http.StatusConflict {
		t.Fatalf("plafond: %d", reponse.StatusCode)
	}
	autre, err := st.CreateUser(ctx, "z@example.com", "autre", "x", "user")
	if err != nil {
		t.Fatal(err)
	}
	cleAutre, err := st.CreerCle(ctx, autre.ID, "t", []string{"read", "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if reponse := appelWebhook(t, base, cleAutre, http.MethodGet, "/api/v1/webhooks/1/deliveries", ""); reponse.StatusCode != http.StatusNotFound {
		t.Fatalf("cloisonnement: %d", reponse.StatusCode)
	}
}

func TestWebhookDesactivation(t *testing.T) {
	base, st, userID := webhookEnv(t)
	ctx := context.Background()
	cle, err := st.CreerCle(ctx, userID, "t", []string{"read", "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if reponse := appelWebhook(t, base, cle, http.MethodPost, "/api/v1/webhooks", `{"url":"http://127.0.0.1:1/h","events":["hit.created"]}`); reponse.StatusCode != http.StatusCreated {
		t.Fatalf("creation: %d", reponse.StatusCode)
	}
	if err := st.EmpilerLivraison(ctx, userID, "hit.created", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if reponse := appelWebhook(t, base, cle, http.MethodPatch, "/api/v1/webhooks/1", `{"active":false}`); reponse.StatusCode != http.StatusNoContent {
		t.Fatalf("desactivation: %d", reponse.StatusCode)
	}
	if dues, err := st.LivraisonsDues(ctx, 10); err != nil || len(dues) != 0 {
		t.Fatalf("livraison encore due: %v %v", dues, err)
	}
	liste, err := st.Webhooks(ctx, userID)
	if err != nil || len(liste) != 1 || liste[0].Active {
		t.Fatalf("etat non bascule: %+v %v", liste, err)
	}
	if reponse := appelWebhook(t, base, cle, http.MethodPatch, "/api/v1/webhooks/1", `{}`); reponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("champ absent: %d", reponse.StatusCode)
	}
	if reponse := appelWebhook(t, base, cle, http.MethodPatch, "/api/v1/webhooks/999", `{"active":true}`); reponse.StatusCode != http.StatusNotFound {
		t.Fatalf("inconnu: %d", reponse.StatusCode)
	}
	if reponse := appelWebhook(t, base, cle, http.MethodPatch, "/api/v1/webhooks/1", `{"active":true}`); reponse.StatusCode != http.StatusNoContent {
		t.Fatalf("reactivation: %d", reponse.StatusCode)
	}
	if dues, err := st.LivraisonsDues(ctx, 10); err != nil || len(dues) != 1 {
		t.Fatalf("livraison non reprise: %v %v", dues, err)
	}
}

func TestMetriquesScan(t *testing.T) {
	base, st, userID := webhookEnv(t)
	ctx := context.Background()
	cle, err := st.CreerCle(ctx, userID, "t", []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	liste, err := st.CreateList(ctx, userID, "m", "L7", []string{"a.example"}, true)
	if err != nil {
		t.Fatal(err)
	}
	chemin, err := st.CreatePath(ctx, userID, "/", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	debut := time.Now().UTC().Add(-2 * time.Second)
	fin := debut.Add(time.Second)
	_, err = st.DB().ExecContext(ctx, "INSERT INTO cracks(id,user_id,list_id,path_id,status,started_at,finished_at,stats_json,authorization_confirmed) VALUES(900,?,?,?,?,?,?,?,1)", userID, liste.ID, chemin.ID, "completed", debut.Format(time.RFC3339), fin.Format(time.RFC3339), `{"requests":20,"hits":5,"errors":2}`)
	if err != nil {
		t.Fatal(err)
	}
	reponse := appelWebhook(t, base, cle, http.MethodGet, "/api/v1/scans/900/metrics", "")
	if reponse.StatusCode != http.StatusOK {
		t.Fatalf("metriques: %d", reponse.StatusCode)
	}
	var corps struct {
		Counters map[string]int     `json:"counters"`
		Rates    map[string]float64 `json:"rates"`
		Duree    float64            `json:"duration_seconds"`
	}
	if err := json.NewDecoder(reponse.Body).Decode(&corps); err != nil {
		t.Fatal(err)
	}
	if corps.Counters["requests"] != 20 || corps.Counters["hits"] != 5 {
		t.Fatalf("compteurs: %+v", corps.Counters)
	}
	if corps.Duree < 0.9 || corps.Duree > 1.1 {
		t.Fatalf("duree: %v", corps.Duree)
	}
	if corps.Rates["hits_per_1000_requests"] != 250 || corps.Rates["errors_per_1000_requests"] != 100 {
		t.Fatalf("taux: %+v", corps.Rates)
	}
	if reponse := appelWebhook(t, base, cle, http.MethodGet, "/api/v1/scans/999999/metrics", ""); reponse.StatusCode != http.StatusNotFound {
		t.Fatalf("inconnu: %d", reponse.StatusCode)
	}
}
