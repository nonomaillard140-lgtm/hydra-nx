package mailer

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func serveurPUT(t *testing.T) (*httptest.Server, map[string][]byte, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	ecrits := map[string][]byte{}
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			corps, _ := io.ReadAll(r.Body)
			mu.Lock()
			ecrits[r.URL.Path] = corps
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case http.MethodDelete:
			mu.Lock()
			delete(ecrits, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			mu.Lock()
			_, present := ecrits[r.URL.Path]
			mu.Unlock()
			if !present {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, "missing")
		}
	}))
	t.Cleanup(serveur.Close)
	return serveur, ecrits, &mu
}

func TestDeployerPUT(t *testing.T) {
	serveur, ecrits, mu := serveurPUT(t)
	ancien := Schema
	Schema = "http"
	t.Cleanup(func() { Schema = ancien })
	cible := strings.TrimPrefix(serveur.URL, "http://")

	lien, err := DeployerPUT(context.Background(), cible, "/")
	if err != nil {
		t.Fatal(err)
	}
	chemin, _, _ := strings.Cut(strings.TrimPrefix(lien, "http://"+cible), "?")
	if !strings.HasSuffix(chemin, ".php") {
		t.Fatalf("chemin inattendu: %q", chemin)
	}
	mu.Lock()
	_, present := ecrits[chemin]
	mu.Unlock()
	if !present {
		t.Fatal("fichier non ecrit")
	}
	SupprimerPUT(cible, chemin)
	mu.Lock()
	_, encore := ecrits[chemin]
	mu.Unlock()
	if encore {
		t.Fatal("fichier non supprime")
	}
}

func TestDeployerPUTRefus(t *testing.T) {
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer serveur.Close()
	ancien := Schema
	Schema = "http"
	defer func() { Schema = ancien }()
	if _, err := DeployerPUT(context.Background(), strings.TrimPrefix(serveur.URL, "http://"), "/"); err == nil {
		t.Fatal("405 accepte a tort")
	}
}
