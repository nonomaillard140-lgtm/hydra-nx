package nuage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const pageAccueil = `<html><a href="/s/AbCdEf123456">partage</a></html>`
const statut = `{"installed":true,"maintenance":false,"productname":"Nextcloud","version":"28.0.1.1"}`

func fauxNuage(t *testing.T) (*httptest.Server, map[string]string) {
	t.Helper()
	var verrou sync.Mutex
	stock := map[string]string{}
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verrou.Lock()
		defer verrou.Unlock()
		switch {
		case r.URL.Path == "/status.php":
			_, _ = w.Write([]byte(statut))
		case r.URL.Path == "/":
			_, _ = w.Write([]byte(pageAccueil))
		case r.Method == "PROPFIND" && strings.HasPrefix(r.URL.Path, "/public.php/dav/files/AbCdEf123456/"):
			w.WriteHeader(207)
			_, _ = w.Write([]byte(`<?xml version="1.0"?><d:multistatus/>`))
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/public.php/dav/files/AbCdEf123456/"):
			stock[r.URL.Path] = "ok"
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/public.php/dav/files/AbCdEf123456/"):
			if _, existe := stock[r.URL.Path]; !existe {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(stock, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return serveur, stock
}

func TestEstNextcloud(t *testing.T) {
	if !EstNextcloud([]byte(statut)) {
		t.Fatal("instance non reconnue")
	}
	if EstNextcloud([]byte(`{"installed":false,"productname":"Nextcloud"}`)) {
		t.Fatal("instance non installee acceptee")
	}
	if EstNextcloud([]byte(`{"installed":true,"productname":"ownCloud"}`)) {
		t.Fatal("ownCloud accepte")
	}
}

func TestJetons(t *testing.T) {
	jetons := Jetons([]byte(pageAccueil + `<a href="/s/AbCdEf123456">bis</a><a href="/s/Zz99yy88xx">c</a>`))
	if len(jetons) != 2 {
		t.Fatalf("jetons inattendus: %v", jetons)
	}
	if jetons[0] != "AbCdEf123456" {
		t.Fatalf("ordre inattendu: %v", jetons)
	}
}

func TestPartageEtDepot(t *testing.T) {
	serveur, stock := fauxNuage(t)
	defer serveur.Close()
	ctx := context.Background()
	if !PartageOuvert(ctx, serveur.URL, "AbCdEf123456") {
		t.Fatal("partage ouvert non reconnu")
	}
	if PartageOuvert(ctx, serveur.URL, "Inconnu12345") {
		t.Fatal("partage inexistant accepte")
	}
	if err := Ecrire(ctx, serveur.URL, "AbCdEf123456", "nx_preuve.php", []byte("x")); err != nil {
		t.Fatalf("depot: %v", err)
	}
	if len(stock) != 1 {
		t.Fatalf("fichier non depose: %v", stock)
	}
	if err := Supprimer(ctx, serveur.URL, "AbCdEf123456", "nx_preuve.php"); err != nil {
		t.Fatalf("suppression: %v", err)
	}
	if len(stock) != 0 {
		t.Fatalf("fichier toujours present: %v", stock)
	}
}
