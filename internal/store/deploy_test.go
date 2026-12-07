package store_test

import (
	"context"
	"testing"
	"time"

	"hydra/internal/store"
)

func preparerBail(t *testing.T) (*store.Store, int64) {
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
	user, err := st.CreateUser(ctx, "bail@test.fr", "bail", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	liste, err := st.CreateList(ctx, user.ID, "lab", "L7", []string{"h.test"}, true)
	if err != nil {
		t.Fatal(err)
	}
	chemin, err := st.CreatePath(ctx, user.ID, "/.env", nil, "config")
	if err != nil {
		t.Fatal(err)
	}
	crack, err := st.CreateCrack(ctx, user.ID, liste.ID, chemin.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	hit, err := st.UpsertHit(ctx, store.Hit{CrackID: crack.ID, UserID: user.ID, Host: "h.test", Path: "/.env",
		Vuln: "env_exposure", Service: "generic", SecretRedacted: "A=1", SecretHash: "empreinte-bail", Status: "valid"})
	if err != nil {
		t.Fatal(err)
	}
	return st, hit.ID
}

func TestBailDeploy(t *testing.T) {
	ctx := context.Background()
	st, id := preparerBail(t)

	pris, err := st.AcquiertDeploy(ctx, id, "h.test", "un", 5*time.Minute)
	if err != nil || !pris {
		t.Fatalf("premier bail: %v %v", pris, err)
	}
	pris, err = st.AcquiertDeploy(ctx, id, "h.test", "deux", 5*time.Minute)
	if err != nil || pris {
		t.Fatalf("second bail accepte a tort: %v %v", pris, err)
	}
	if err := st.LibereDeploy(ctx, "deux"); err != nil {
		t.Fatal(err)
	}
	pris, _ = st.AcquiertDeploy(ctx, id, "h.test", "trois", 5*time.Minute)
	if pris {
		t.Fatal("liberation par un non-detenteur acceptee")
	}
	if err := st.LibereDeploy(ctx, "un"); err != nil {
		t.Fatal(err)
	}
	pris, err = st.AcquiertDeploy(ctx, id, "h.test", "trois", 5*time.Minute)
	if err != nil || !pris {
		t.Fatalf("bail apres liberation: %v %v", pris, err)
	}
	if _, err := st.DB().ExecContext(ctx, "UPDATE hits SET deploying_at=datetime('now','-10 minutes') WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	pris, err = st.AcquiertDeploy(ctx, id, "h.test", "quatre", 5*time.Minute)
	if err != nil || !pris {
		t.Fatalf("bail expire non repris: %v %v", pris, err)
	}
}
