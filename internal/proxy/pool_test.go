package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func cible(t *testing.T) *httptest.Server {
	t.Helper()
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("cible"))
	}))
	t.Cleanup(serveur.Close)
	return serveur
}

func client(pool *Pool) *http.Client {
	return &http.Client{Transport: pool}
}

func TestNouveauVide(t *testing.T) {
	if Nouveau("  \n ", &http.Transport{}) != nil {
		t.Fatal("pool vide accepte")
	}
}

func TestPassageParProxy(t *testing.T) {
	cible := cible(t)
	passe := false
	mandataire := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		passe = true
		reponse, err := http.Get(r.URL.String())
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer reponse.Body.Close()
		corps, _ := io.ReadAll(reponse.Body)
		_, _ = w.Write(corps)
	}))
	defer mandataire.Close()
	pool := Nouveau(mandataire.URL, &http.Transport{})
	if pool == nil {
		t.Fatal("pool non construit")
	}
	reponse, err := client(pool).Get(cible.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer reponse.Body.Close()
	corps, _ := io.ReadAll(reponse.Body)
	if !passe || string(corps) != "cible" {
		t.Fatalf("proxy non utilise: passe=%v corps=%q", passe, corps)
	}
}

func TestRepliDirect(t *testing.T) {
	cible := cible(t)
	ecoute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	morte := "http://" + ecoute.Addr().String()
	ecoute.Close()
	pool := Nouveau(morte, &http.Transport{})
	if pool == nil {
		t.Fatal("pool non construit")
	}
	reponse, err := client(pool).Get(cible.URL)
	if err != nil {
		t.Fatalf("repli direct echoue: %v", err)
	}
	defer reponse.Body.Close()
	corps, _ := io.ReadAll(reponse.Body)
	if string(corps) != "cible" {
		t.Fatalf("corps inattendu: %q", corps)
	}
}

func TestColleParHote(t *testing.T) {
	premier := &httptest.Server{}
	_ = premier
	a, _ := net.Listen("tcp", "127.0.0.1:0")
	b, _ := net.Listen("tcp", "127.0.0.1:0")
	defer a.Close()
	defer b.Close()
	pool := Nouveau("http://"+a.Addr().String()+",http://"+b.Addr().String(), &http.Transport{})
	if pool.Proxies() != 2 {
		t.Fatalf("proxies: %d", pool.Proxies())
	}
	choisi := pool.choisir("exemple.tld:80")
	if choisi == nil {
		t.Fatal("aucun proxy choisi")
	}
	encore := pool.choisir("exemple.tld:80")
	if choisi.adresse.String() != encore.adresse.String() {
		t.Fatalf("proxy non colle: %s puis %s", choisi.adresse, encore.adresse)
	}
	autre := pool.choisir("autre.tld:80")
	if autre == nil {
		t.Fatal("aucun proxy pour le second hote")
	}
}

func TestFormatCourt(t *testing.T) {
	pool := Nouveau("10.0.0.1:8080:utilisateur:secret\n10.0.0.2:3128", &http.Transport{})
	if pool == nil || pool.Proxies() != 2 {
		t.Fatalf("proxies non retenus")
	}
	premier := pool.entrees[0].adresse
	if premier.Host != "10.0.0.1:8080" || premier.User == nil || premier.User.Username() != "utilisateur" || premier.Scheme != "socks5" {
		t.Fatalf("premier proxy mal analyse: %s", premier)
	}
	if second := pool.entrees[1].adresse; second.Host != "10.0.0.2:3128" || second.User != nil {
		t.Fatalf("second proxy mal analyse: %s", second)
	}
}
