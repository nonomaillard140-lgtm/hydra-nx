package store_test

import (
	"context"
	"testing"
	"time"

	"hydra/internal/store"
)

func preparerBail(t *testing.T) (*store.Store, store.User, store.Crack, int64) {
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
	return st, user, crack, hit.ID
}

func TestBailDeploy(t *testing.T) {
	ctx := context.Background()
	st, _, _, id := preparerBail(t)

	pris, err := st.AcquiertDeploy(ctx, id, "h.test", "un", 5*time.Minute, false)
	if err != nil || !pris {
		t.Fatalf("premier bail: %v %v", pris, err)
	}
	pris, err = st.AcquiertDeploy(ctx, id, "h.test", "deux", 5*time.Minute, false)
	if err != nil || pris {
		t.Fatalf("second bail accepte a tort: %v %v", pris, err)
	}
	if err := st.LibereDeploy(ctx, "deux"); err != nil {
		t.Fatal(err)
	}
	pris, _ = st.AcquiertDeploy(ctx, id, "h.test", "trois", 5*time.Minute, false)
	if pris {
		t.Fatal("liberation par un non-detenteur acceptee")
	}
	if err := st.LibereDeploy(ctx, "un"); err != nil {
		t.Fatal(err)
	}
	pris, err = st.AcquiertDeploy(ctx, id, "h.test", "trois", 5*time.Minute, false)
	if err != nil || !pris {
		t.Fatalf("bail apres liberation: %v %v", pris, err)
	}
	if _, err := st.DB().ExecContext(ctx, "UPDATE hits SET deploying_at=datetime('now','-10 minutes') WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	pris, err = st.AcquiertDeploy(ctx, id, "h.test", "quatre", 5*time.Minute, false)
	if err != nil || !pris {
		t.Fatalf("bail expire non repris: %v %v", pris, err)
	}
}

func TestBailForce(t *testing.T) {
	ctx := context.Background()
	st, user, crack, id := preparerBail(t)
	autre, err := st.UpsertHit(ctx, store.Hit{CrackID: crack.ID, UserID: user.ID, Host: "h.test", Path: "/x",
		Vuln: "env_exposure", Service: "generic", SecretRedacted: "B=2", SecretHash: "empreinte-autre", Status: "valid"})
	if err != nil {
		t.Fatal(err)
	}
	pris, err := st.AcquiertDeploy(ctx, autre.ID, "h.test", "un", 5*time.Minute, false)
	if err != nil || !pris {
		t.Fatalf("bail initial: %v %v", pris, err)
	}
	pris, err = st.AcquiertDeploy(ctx, id, "h.test", "deux", 5*time.Minute, true)
	if err != nil || !pris {
		t.Fatalf("forcage refuse: %v %v", pris, err)
	}
	var restants int
	if err := st.DB().QueryRowContext(ctx, "SELECT COUNT(1) FROM hits WHERE deploying_at IS NOT NULL").Scan(&restants); err != nil {
		t.Fatal(err)
	}
	if restants != 1 {
		t.Fatalf("baux residuels apres forcage: %d", restants)
	}
	pris, _ = st.AcquiertDeploy(ctx, autre.ID, "h.test", "trois", 5*time.Minute, false)
	if pris {
		t.Fatal("l'hote reste accessible apres forcage")
	}
	if err := st.LibereDeploy(ctx, "deux"); err != nil {
		t.Fatal(err)
	}
	pris, _ = st.AcquiertDeploy(ctx, autre.ID, "h.test", "trois", 5*time.Minute, false)
	if !pris {
		t.Fatal("bail force non rendu")
	}
}
