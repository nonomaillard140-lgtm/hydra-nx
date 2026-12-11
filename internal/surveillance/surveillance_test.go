package surveillance

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"hydra/internal/store"
)

func TestVerifier(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	vivant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("missing"))
	}))
	defer vivant.Close()
	supprime := false
	mort := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			supprime = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mort.Close()
	utilisateur, err := st.CreateUser(ctx, "surveillance@example.tld", "surveillance", "x", "admin")
	if err != nil {
		t.Fatal(err)
	}
	liste, err := st.CreateList(ctx, utilisateur.ID, "banc", "L7", []string{"127.0.0.1"}, true)
	if err != nil {
		t.Fatal(err)
	}
	chemin, err := st.CreatePath(ctx, utilisateur.ID, "/", []string{"/"}, "banc")
	if err != nil {
		t.Fatal(err)
	}
	crack, err := st.CreateCrack(ctx, utilisateur.ID, liste.ID, chemin.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, lien := range []string{vivant.URL + "/a.php?pass=x", mort.URL + "/b.php?pass=y"} {
		methode := "put:/"
		if i == 0 {
			methode = "adminer:/adminer.php"
		}
		adresse, _ := url.Parse(lien)
		hote := adresse.Host
		if _, err := st.UpsertHit(ctx, store.Hit{CrackID: crack.ID, UserID: utilisateur.ID, Host: hote, Path: "/x.php", Vuln: "mailer-php",
			Service: "php-mailer", SecretRedacted: lien, SecretHash: string(rune('a' + i)), Status: "valid", Method: methode}); err != nil {
			t.Fatal(err)
		}
	}
	vivants, morts := Verifier(ctx, st)
	if vivants != 1 || morts != 1 {
		t.Fatalf("bilan inattendu: %d vivants, %d morts", vivants, morts)
	}
	hits, err := st.Hits(ctx, 0, "php-mailer", "dead", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].SecretRedacted != mort.URL+"/b.php?pass=y" {
		t.Fatalf("preuve morte mal marquee: %+v", hits)
	}
	if !supprime {
		t.Fatal("fichier mort non supprime")
	}
}
