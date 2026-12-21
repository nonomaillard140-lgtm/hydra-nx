package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hydra/internal/store"
)

func base(t *testing.T) (*store.Store, int64) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("ouvrir le store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrer: %v", err)
	}
	u, err := st.CreateUser(ctx, "a@b.c", "essai", "x", "user")
	if err != nil {
		t.Fatalf("creer l utilisateur: %v", err)
	}
	return st, u.ID
}

func TestSignature(t *testing.T) {
	charge := []byte(`{"a":1}`)
	sig := Signature("secret", charge)
	if !strings.HasPrefix(sig, "sha256=") || len(sig) != 71 {
		t.Fatalf("format inattendu: %q", sig)
	}
	if sig != Signature("secret", charge) {
		t.Fatal("signature non deterministe")
	}
	if sig == Signature("autre", charge) || sig == Signature("secret", []byte(`{"a":2}`)) {
		t.Fatal("signature insensible au secret ou au corps")
	}
}

func TestPasseLivreEtSigne(t *testing.T) {
	ctx := context.Background()
	st, userID := base(t)
	var recu, corps, evenement string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		corps = string(b)
		recu = r.Header.Get("X-Tiger-Signature")
		evenement = r.Header.Get("X-Tiger-Event")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	secret, err := st.CreerWebhook(ctx, userID, srv.URL, []string{"hit.created"})
	if err != nil {
		t.Fatalf("creer le webhook: %v", err)
	}
	if err := st.EmpilerLivraison(ctx, userID, "hit.created", []byte(`{"id":7}`)); err != nil {
		t.Fatalf("empiler: %v", err)
	}
	if err := st.EmpilerLivraison(ctx, userID, "job.finished", []byte(`{"id":8}`)); err != nil {
		t.Fatalf("empiler: %v", err)
	}
	if err := Passe(ctx, st, srv.Client()); err != nil {
		t.Fatalf("passe: %v", err)
	}
	var enveloppe struct {
		Event string          `json:"event"`
		At    int64           `json:"at"`
		Data  json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(corps), &enveloppe); err != nil {
		t.Fatalf("enveloppe illisible: %v", err)
	}
	if enveloppe.Event != "hit.created" || string(enveloppe.Data) != `{"id":7}` || enveloppe.At == 0 {
		t.Fatalf("enveloppe inattendue: %s", corps)
	}
	if evenement != "hit.created" {
		t.Fatalf("en-tete: %q", evenement)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(corps))
	if recu != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("signature invalide: %q", recu)
	}
	dues, err := st.LivraisonsDues(ctx, 10)
	if err != nil || len(dues) != 0 {
		t.Fatalf("livraisons restantes: %v %v", dues, err)
	}
}

func TestPasseReprend(t *testing.T) {
	ctx := context.Background()
	st, userID := base(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Close()
	if _, err := st.CreerWebhook(ctx, userID, srv.URL, []string{"hit.created"}); err != nil {
		t.Fatalf("creer le webhook: %v", err)
	}
	if err := st.EmpilerLivraison(ctx, userID, "hit.created", []byte(`{}`)); err != nil {
		t.Fatalf("empiler: %v", err)
	}
	if err := Passe(ctx, st, &http.Client{Timeout: time.Second}); err != nil {
		t.Fatalf("passe: %v", err)
	}
	var statut, prochaine string
	var tentatives int
	if err := st.DB().QueryRowContext(ctx, "SELECT status,attempts,next_at FROM deliveries").Scan(&statut, &tentatives, &prochaine); err != nil {
		t.Fatalf("relire: %v", err)
	}
	if statut != "pending" || tentatives != 1 {
		t.Fatalf("statut %q tentatives %d", statut, tentatives)
	}
	echeance, err := time.Parse(time.RFC3339, prochaine)
	if err != nil {
		t.Fatalf("echeance: %v", err)
	}
	if time.Until(echeance) <= 0 {
		t.Fatalf("echeance deja passee: %s", prochaine)
	}
}
