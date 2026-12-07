package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"hydra/internal/store"
)

func scannerTest(t *testing.T) *Scanner {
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
	return NewScanner(st, 5*time.Second, 2)
}

func TestPutDisponible(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut || r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer serveur.Close()
	base, _ := url.Parse(serveur.URL)
	if !scannerTest(t).putDisponible(context.Background(), base) {
		t.Fatal("PUT non detecte")
	}
}

func TestPutRefuse(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer serveur.Close()
	base, _ := url.Parse(serveur.URL)
	if scannerTest(t).putDisponible(context.Background(), base) {
		t.Fatal("PUT accepte a tort")
	}
}
