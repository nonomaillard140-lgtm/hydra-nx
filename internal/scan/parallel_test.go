package scan_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hydra/internal/auth"
	"hydra/internal/scan"
	"hydra/internal/store"
)

func TestCiblesTraiteesEnParallele(t *testing.T) {
	cibles := make([]string, 0, 3)
	for i := 0; i < 4; i++ {
		numero := i
		serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(300 * time.Millisecond)
			if r.URL.Path == "/.env" {
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, "DB_PASSWORD=valeur-distincte-%d-suffisamment-longue\n", numero)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer serveur.Close()
		cibles = append(cibles, strings.TrimPrefix(serveur.URL, "http://"))
	}
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(ctx, "target_workers", "4")
	hash, _ := auth.HashPassword("parallel-passphrase")
	user, err := st.CreateUser(ctx, "parallel@example.com", "parallel", hash, "admin")
	if err != nil {
		t.Fatal(err)
	}
	list, err := st.CreateList(ctx, user.ID, "lab", "L7", cibles, true)
	if err != nil {
		t.Fatal(err)
	}
	path, err := st.CreatePath(ctx, user.ID, "/.env", []string{"/.env"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	crack, err := st.CreateCrack(ctx, user.ID, list.ID, path.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	scanner := scan.NewScanner(st, 5*time.Second, 2)
	debut := time.Now()
	if err := scanner.RunCrack(ctx, crack.ID); err != nil {
		t.Fatal(err)
	}
	duree := time.Since(debut)
	hits, err := st.Hits(ctx, user.ID, "", "", "", 10)
	if err != nil || len(hits) != 4 {
		t.Fatalf("hits inattendus: %d %v", len(hits), err)
	}
	if duree > 2200*time.Millisecond {
		t.Fatalf("cibles restées en série: %s", duree)
	}
}
