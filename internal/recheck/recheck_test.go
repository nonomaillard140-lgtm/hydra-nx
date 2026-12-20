package recheck

import (
	"context"
	"testing"

	"hydra/internal/store"
)

func TestPasse(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	utilisateur, _ := st.CreateUser(ctx, "banc@example.tld", "banc", "x", "admin")
	liste, _ := st.CreateList(ctx, utilisateur.ID, "banc", "L7", []string{"127.0.0.1"}, true)
	chemin, _ := st.CreatePath(ctx, utilisateur.ID, "/", []string{"/"}, "banc")
	crack, _ := st.CreateCrack(ctx, utilisateur.ID, liste.ID, chemin.ID, true)
	secret, _ := st.Encrypt("valeur")
	preuve, err := st.UpsertHit(ctx, store.Hit{CrackID: crack.ID, UserID: utilisateur.ID, Host: "hote.tld",
		Path: "/.env", Vuln: "env_exposure", Service: "generic", SecretRedacted: "CLE=valeur",
		SecretHash: "h", SecretEnc: secret, Status: "raw"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Passe(ctx, st); err != nil {
		t.Fatalf("passe: %v", err)
	}
	relu, err := st.HitByID(ctx, preuve.ID, utilisateur.ID)
	if err != nil {
		t.Fatalf("preuve perdue: %v", err)
	}
	if relu.Status != "raw" && relu.Status != "valid" && relu.Status != "invalid" {
		t.Fatalf("statut inattendu: %s", relu.Status)
	}
}
