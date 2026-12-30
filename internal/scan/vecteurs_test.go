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
	if libre, _ := scannerTest(t).putDisponible(context.Background(), base); !libre {
		t.Fatal("PUT non detecte")
	}
}

func TestPutRefuse(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer serveur.Close()
	base, _ := url.Parse(serveur.URL)
	if libre, _ := scannerTest(t).putDisponible(context.Background(), base); libre {
		t.Fatal("PUT accepte a tort")
	}
}

func bancVecteur(t *testing.T) (*Scanner, store.Crack) {
	t.Helper()
	scanner := scannerTest(t)
	ctx := context.Background()
	user, err := scanner.store.CreateUser(ctx, "vecteur@example.com", "vecteur", "x", "admin")
	if err != nil {
		t.Fatal(err)
	}
	list, err := scanner.store.CreateList(ctx, user.ID, "banc", "L7", []string{"127.0.0.1"}, true)
	if err != nil {
		t.Fatal(err)
	}
	path, err := scanner.store.CreatePath(ctx, user.ID, "/.env", []string{"/.env"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	crack, err := scanner.store.CreateCrack(ctx, user.ID, list.ID, path.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	return scanner, crack
}

func TestDecouvrirEndpoints(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elfinder/php/connector.minimal.php" {
			_, _ = w.Write([]byte(`{"cwd":"/","uplMaxSize":"2M"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer serveur.Close()
	scanner, crack := bancVecteur(t)
	base, _ := url.Parse(serveur.URL)
	scanner.decouvrirEndpoints(context.Background(), crack, base.Host, base, &budgetRequetes{})
	hits, err := scanner.store.Hits(context.Background(), crack.UserID, "upload", "", base.Host, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits inattendus: %d", len(hits))
	}
	if hits[0].Method != "elfinder:/elfinder/php/connector.minimal.php" {
		t.Fatalf("methode inattendue: %q", hits[0].Method)
	}
}

func TestDecouvrirEndpointsSansSignature(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html>page quelconque</html>`))
	}))
	defer serveur.Close()
	scanner, crack := bancVecteur(t)
	base, _ := url.Parse(serveur.URL)
	scanner.decouvrirEndpoints(context.Background(), crack, base.Host, base, &budgetRequetes{})
	hits, err := scanner.store.Hits(context.Background(), crack.UserID, "upload", "", base.Host, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("hits inattendus: %d", len(hits))
	}
}

func TestDavDisponible(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PROPFIND" && r.URL.Path == "/dav/" {
			w.WriteHeader(207)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer serveur.Close()
	scanner, crack := bancVecteur(t)
	base, _ := url.Parse(serveur.URL)
	scanner.decouvrirVecteurs(context.Background(), crack, base.Host, base, &Stats{}, &budgetRequetes{}, nil)
	hits, err := scanner.store.Hits(context.Background(), crack.UserID, "upload", "", base.Host, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, hit := range hits {
		if hit.Method == "dav:/dav/" {
			return
		}
	}
	t.Fatalf("vecteur dav absent: %+v", hits)
}

func TestDavRefuse(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer serveur.Close()
	scanner, crack := bancVecteur(t)
	base, _ := url.Parse(serveur.URL)
	if chemin, _ := scanner.davDisponible(context.Background(), base); chemin != "" {
		t.Fatalf("dav detecte a tort: %q", chemin)
	}
	_ = crack
}

func TestDecouvrirFormulaires(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<a href="/contact.php">contact</a><a href="/a-propos">a</a><a href="/style.css">c</a>`))
		case "/contact.php":
			_, _ = w.Write([]byte(`<form action="/envoi.php" method="post" enctype="multipart/form-data"><input type="file" name="f"></form>`))
		default:
			_, _ = w.Write([]byte(`<p>page</p>`))
		}
	}))
	defer serveur.Close()
	scanner, crack := bancVecteur(t)
	base, _ := url.Parse(serveur.URL)
	scanner.decouvrirFormulaires(context.Background(), crack, base.Host, base, &budgetRequetes{}, nil)
	hits, err := scanner.store.Hits(context.Background(), crack.UserID, "upload", "", base.Host, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits inattendus: %+v", hits)
	}
	if hits[0].Method != "formulaire:/contact.php" {
		t.Fatalf("methode inattendue: %q", hits[0].Method)
	}
}

func TestLiensPage(t *testing.T) {
	base, _ := url.Parse("https://exemple.tld/page")
	page := []byte(`<a href="/interne">i</a><a href="https://autre.tld/x">e</a><a href="/style.css">c</a><a href="mailto:a@b.tld">m</a><a href="#ancre">a</a><a href="/logout.php">o</a>`)
	liens := liensPage(page, base)
	if len(liens) != 1 || liens[0] != "/interne" {
		t.Fatalf("liens inattendus: %v", liens)
	}
}

func TestDecouvrirAdminer(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/adminer.php" {
			_, _ = w.Write([]byte(`<html><title>Adminer</title><a href="?logout">x</a></html>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer serveur.Close()
	scanner, crack := bancVecteur(t)
	base, _ := url.Parse(serveur.URL)
	scanner.decouvrirAdminer(context.Background(), crack, base.Host, base)
	hits, err := scanner.store.Hits(context.Background(), crack.UserID, "upload", "", base.Host, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].Method != "adminer:/adminer.php" {
		t.Fatalf("hits inattendus: %+v", hits)
	}
}

func TestAmorces(t *testing.T) {
	var adresse string
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = w.Write([]byte("Sitemap: http://" + adresse + "/sitemap.xml\n"))
		case "/sitemap.xml":
			_, _ = w.Write([]byte(`<urlset><url><loc>http://` + adresse + `/contact.php</loc></url></urlset>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer serveur.Close()
	base, _ := url.Parse(serveur.URL)
	adresse = base.Host
	scanner := scannerTest(t)
	chemins := amorces(context.Background(), scanner, base)
	trouve := false
	for _, chemin := range chemins {
		if chemin == "/contact.php" {
			trouve = true
		}
	}
	if !trouve {
		t.Fatalf("sitemap non exploite: %v", chemins)
	}
}

func TestBudgetEpuise(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer serveur.Close()
	scanner, crack := bancVecteur(t)
	base, _ := url.Parse(serveur.URL)
	stats := &Stats{}
	scanner.decouvrirVecteurs(context.Background(), crack, base.Host, base, stats, &budgetRequetes{max: 1}, nil)
	if stats.Vecteurs["budget"] != "epuise" {
		t.Fatalf("budget non applique: %+v", stats.Vecteurs)
	}
	if _, sonde := stats.Vecteurs["adminer"]; sonde {
		t.Fatal("adminer sonde malgre budget")
	}
}
