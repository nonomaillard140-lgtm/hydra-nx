package cpanel

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestDeposer(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/execute/Fileman/upload_files" {
			t.Errorf("chemin inattendu: %s", r.URL.Path)
		}
		utilisateur, secret, ok := r.BasicAuth()
		if !ok || utilisateur != "u" || secret != "s" {
			t.Errorf("authentification absente")
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("multipart illisible: %v", err)
		}
		fichier, _, err := r.FormFile("file-1")
		if err != nil {
			t.Errorf("fichier absent: %v", err)
		} else {
			contenu, _ := io.ReadAll(fichier)
			if string(contenu) != "<?php" {
				t.Errorf("contenu inattendu: %q", contenu)
			}
		}
		if r.FormValue("dir") != "/public_html" {
			t.Errorf("dossier inattendu: %s", r.FormValue("dir"))
		}
		fmt.Fprint(w, `{"status":1}`)
	}))
	defer serveur.Close()
	adresse, _ := url.Parse(serveur.URL)
	ancienSchema, ancienPort := Schema, Port
	Schema, Port = "http", adresse.Port()
	defer func() { Schema, Port = ancienSchema, ancienPort }()
	chemin, err := Deposer(adresse.Hostname(), "u", "s", "/public_html", "x.php", []byte("<?php"))
	if err != nil {
		t.Fatal(err)
	}
	if chemin != "/public_html/x.php" {
		t.Fatalf("chemin inattendu: %s", chemin)
	}
}

func TestRefus(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":0,"errors":["accès refusé"]}`)
	}))
	defer serveur.Close()
	adresse, _ := url.Parse(serveur.URL)
	ancienSchema, ancienPort := Schema, Port
	Schema, Port = "http", adresse.Port()
	defer func() { Schema, Port = ancienSchema, ancienPort }()
	if _, err := Deposer(adresse.Hostname(), "u", "s", "/public_html", "x.php", []byte("<?php")); err == nil {
		t.Fatal("refus non remonté")
	}
}

func TestVerifier(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/execute/StatsBar/get_stats" {
			t.Errorf("chemin inattendu: %s", r.URL.Path)
		}
		utilisateur, secret, ok := r.BasicAuth()
		if !ok || utilisateur != "u" || secret != "s" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"status":1}`)
	}))
	defer serveur.Close()
	adresse, _ := url.Parse(serveur.URL)
	ancienSchema, ancienPort := Schema, Port
	Schema, Port = "http", adresse.Port()
	defer func() { Schema, Port = ancienSchema, ancienPort }()
	if err := Verifier(context.Background(), adresse.Hostname(), "u", "s"); err != nil {
		t.Fatal(err)
	}
}

func TestVerifierRefus(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer serveur.Close()
	adresse, _ := url.Parse(serveur.URL)
	ancienSchema, ancienPort := Schema, Port
	Schema, Port = "http", adresse.Port()
	defer func() { Schema, Port = ancienSchema, ancienPort }()
	if err := Verifier(context.Background(), adresse.Hostname(), "u", "s"); err == nil {
		t.Fatal("refus non remonte")
	}
}
