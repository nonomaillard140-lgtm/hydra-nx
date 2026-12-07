package upload

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReconnaitreSignatures(t *testing.T) {
	cas := []struct {
		Type    string
		Corps   string
		Attendu bool
	}{
		{"elfinder", `{"cwd":"/","uplMaxSize":"2M"}`, true},
		{"kcfinder", `<script src="/kcfinder/js/"></script>`, true},
		{"fckeditor", `<Connector resourceType="File">`, true},
		{"elfinder", `<html>rien</html>`, false},
		{"inconnu", `peu importe`, false},
		{"kcfinder", ``, false},
	}
	for _, cas := range cas {
		if obtenu := Reconnaitre(Endpoint{Type: cas.Type}, []byte(cas.Corps)); obtenu != cas.Attendu {
			t.Fatalf("%s: obtenu %v, attendu %v", cas.Type, obtenu, cas.Attendu)
		}
	}
}

func TestDeposerEndpoint(t *testing.T) {
	cas := []struct {
		Type    string
		Reponse string
		Attendu string
	}{
		{"elfinder", `{"added":[{"name":"wp-abc.php"}]}`, "/wp-abc.php"},
		{"kcfinder", `{"files":[{"url":"/upload/wp-abc.php"}]}`, "/upload/wp-abc.php"},
		{"fckeditor", `<Connector><OnUploadCompleted><Url>/userfiles/wp-abc.php</Url></OnUploadCompleted></Connector>`, "/userfiles/wp-abc.php"},
	}
	for _, cas := range cas {
		serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Errorf("%s: multipart: %v", cas.Type, err)
			}
			_, _ = io.WriteString(w, cas.Reponse)
		}))
		chemin, err := DeposerEndpoint(context.Background(), cas.Type, serveur.URL+"/connector.php", "wp-abc.php", []byte("<?php"))
		serveur.Close()
		if err != nil {
			t.Fatalf("%s: %v", cas.Type, err)
		}
		if chemin != cas.Attendu {
			t.Fatalf("%s: chemin %q, attendu %q", cas.Type, chemin, cas.Attendu)
		}
	}
}

func TestDeposerEndpointInconnu(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer serveur.Close()
	if _, err := DeposerEndpoint(context.Background(), "wysiwyg", serveur.URL, "a.php", nil); err == nil {
		t.Fatal("connecteur inconnu accepte")
	}
}

func TestSupprimerEndpoint(t *testing.T) {
	var recu string
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recu = r.URL.RawQuery
	}))
	defer serveur.Close()
	cible := strings.TrimPrefix(serveur.URL, "http://")
	if err := supprimerEndpoint("http", cible, "/elfinder/connector.php", "wp-abc.php", "elfinder"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(recu, "cmd=rm") || !strings.Contains(recu, "targets%5B%5D=l1_") {
		t.Fatalf("requete de suppression inattendue: %s", recu)
	}
}
