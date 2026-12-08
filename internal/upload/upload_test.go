package upload

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestChercher(t *testing.T) {
	base, _ := url.Parse("https://exemple.tld/dossier/page.php")
	page := []byte(`<form action="envoi.php" method="post" enctype="multipart/form-data"><input type="hidden" name="jeton" value="abc"><input type="file" name="fichier"><input type="submit"></form>`)
	trouves := Chercher(page, base)
	if len(trouves) != 1 {
		t.Fatalf("formulaires: %d", len(trouves))
	}
	if trouves[0].Champ != "fichier" || !strings.HasSuffix(trouves[0].Action, "/dossier/envoi.php") {
		t.Fatalf("formulaire inattendu: %+v", trouves[0])
	}
	if trouves[0].Caches["jeton"] != "abc" {
		t.Fatalf("champ caché perdu: %+v", trouves[0].Caches)
	}
}

func TestChercherSansFichier(t *testing.T) {
	base, _ := url.Parse("https://exemple.tld/")
	page := []byte(`<form action="/x" enctype="multipart/form-data"><input name="q"></form><form action="/y"><input type="file" name="f"></form>`)
	if len(Chercher(page, base)) != 0 {
		t.Fatal("formulaire sans envoi de fichier retenu")
	}
}

func TestDeposer(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("multipart illisible: %v", err)
		}
		fichier, _, err := r.FormFile("fichier")
		if err != nil {
			t.Errorf("fichier absent: %v", err)
		} else {
			fichier.Close()
		}
		if r.FormValue("jeton") != "abc" {
			t.Errorf("champ caché perdu")
		}
		fmt.Fprint(w, `<a href="/uploads/x.php">lien</a>`)
	}))
	defer serveur.Close()
	chemin, err := Deposer(context.Background(), Formulaire{Action: serveur.URL + "/envoi.php", Champ: "fichier", Caches: map[string]string{"jeton": "abc"}}, "x.php", []byte("<?php"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(chemin, "/uploads/x.php") {
		t.Fatalf("chemin inattendu: %s", chemin)
	}
}

func TestDeposerSansChemin(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer serveur.Close()
	if _, err := Deposer(context.Background(), Formulaire{Action: serveur.URL + "/u", Champ: "f"}, "x.php", []byte("a")); err == nil {
		t.Fatal("chemin manquant non signalé")
	}
}

func TestDeposerRejoueLesCookies(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc", Path: "/"})
			return
		}
		cookie, err := r.Cookie("sid")
		if err != nil || cookie.Value != "abc" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`<a href="/files/wp-abc.php">lien</a>`))
	}))
	defer serveur.Close()
	base, _ := url.Parse(serveur.URL + "/dossier/page.php")
	formulaires := Chercher([]byte(`<form action="/envoi.php" method="post" enctype="multipart/form-data"><input type="file" name="fichier"></form>`), base)
	if len(formulaires) != 1 {
		t.Fatalf("formulaire non reconnu: %d", len(formulaires))
	}
	chemin, err := Deposer(context.Background(), formulaires[0], "wp-abc.php", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(chemin, "wp-abc.php") {
		t.Fatalf("chemin inattendu: %q", chemin)
	}
}
