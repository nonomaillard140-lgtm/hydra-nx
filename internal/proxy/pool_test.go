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

// mandataire monte un faux proxy HTTP qui transmet reellement.
func mandataire(t *testing.T, compte *int) *httptest.Server {
	t.Helper()
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if compte != nil {
				*compte++
			}
			t.Logf("mandataire: %s", r.URL.String())
		}
		reponse, err := http.Get(r.URL.String())
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer reponse.Body.Close()
		corps, _ := io.ReadAll(reponse.Body)
		_, _ = w.Write(corps)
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

func TestProxyInjoignable(t *testing.T) {
	ecoute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	adresse := "http://" + ecoute.Addr().String()
	ecoute.Close()
	if Nouveau(adresse, &http.Transport{}) != nil {
		t.Fatal("proxy injoignable retenu")
	}
}

func TestPassageParProxy(t *testing.T) {
	cible := cible(t)
	passages := 0
	mandataire := mandataire(t, &passages)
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
	if passages != 1 || string(corps) != "cible" {
		t.Fatalf("proxy non utilise: passages=%d corps=%q", passages, corps)
	}
}

func TestRepliDirect(t *testing.T) {
	cible := cible(t)
	mandataire := mandataire(t, nil)
	pool := Nouveau(mandataire.URL, &http.Transport{})
	if pool == nil {
		t.Fatal("pool non construit")
	}
	mandataire.Close()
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

func TestRotationSurRefus(t *testing.T) {
	cible := cible(t)
	refusant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer refusant.Close()
	passages := 0
	second := mandataire(t, &passages)
	pool := Nouveau(refusant.URL+","+second.URL, &http.Transport{})
	if pool == nil || pool.Proxies() != 2 {
		t.Fatal("pool incomplet")
	}
	reponse, err := client(pool).Get(cible.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer reponse.Body.Close()
	corps, _ := io.ReadAll(reponse.Body)
	if string(corps) != "cible" || passages != 1 {
		t.Fatalf("rotation absente: corps=%q passages=%d", corps, passages)
	}
}

func TestColleParHote(t *testing.T) {
	a := mandataire(t, nil)
	b := mandataire(t, nil)
	pool := Nouveau(a.URL+","+b.URL, &http.Transport{})
	if pool == nil || pool.Proxies() != 2 {
		t.Fatal("pool incomplet")
	}
	premier := pool.choisir("exemple.tld:80", false)
	if premier == nil {
		t.Fatal("aucun proxy choisi")
	}
	encore := pool.choisir("exemple.tld:80", false)
	if premier != encore {
		t.Fatal("proxy non colle")
	}
	autre := pool.choisir("autre.tld:80", false)
	if autre == nil {
		t.Fatal("aucun proxy pour le second hote")
	}
}

func TestFormatCourt(t *testing.T) {
	pool := &Pool{entrees: []*entree{}}
	for _, brut := range []string{"10.0.0.1:8080:utilisateur:secret", "10.0.0.2:3128"} {
		if adresse := analyser(brut); adresse != nil {
			pool.entrees = append(pool.entrees, &entree{adresse: adresse})
		}
	}
	if len(pool.entrees) != 2 {
		t.Fatalf("entrees: %d", len(pool.entrees))
	}
	premier := pool.entrees[0].adresse
	if premier.Host != "10.0.0.1:8080" || premier.User == nil || premier.User.Username() != "utilisateur" || premier.Scheme != "socks5" {
		t.Fatalf("premier proxy mal analyse: %s", premier)
	}
	if second := pool.entrees[1].adresse; second.Host != "10.0.0.2:3128" || second.User != nil {
		t.Fatalf("second proxy mal analyse: %s", second)
	}
}
