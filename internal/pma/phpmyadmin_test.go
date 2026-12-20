package pma

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const pageConnectee = `<html><head><title>phpMyAdmin</title></head><body>
<input type="hidden" name="token" value="t2">
<a href="index.php?server=1&amp;db=banc">banc</a>
</body></html>`

const pageLogin = `<html><head><title>phpMyAdmin</title></head><body>
<form method="post" action="index.php">
<input type="hidden" name="token" value="t1">
<input type="hidden" name="server" value="1">
<input name="pma_username"><input name="pma_password" type="password">
</form></body></html>`

func fauxPma(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/pma/", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("connecte"); err == nil {
			_, _ = w.Write([]byte(pageConnectee))
			return
		}
		_, _ = w.Write([]byte(pageLogin))
	})
	mux.HandleFunc("/pma/index.php", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("route") == "/sql" {
			_ = r.ParseForm()
			requete := r.PostFormValue("sql_query")
			debut := strings.Index(requete, "SELECT '")
			marque := "' INTO OUTFILE '"
			fin := strings.Index(requete, marque)
			if debut < 0 || fin < 0 {
				_, _ = w.Write([]byte("Erreur : requete invalide"))
				return
			}
			contenu := requete[debut+len("SELECT '") : fin]
			contenu = strings.ReplaceAll(contenu, `\\`, `\`)
			contenu = strings.ReplaceAll(contenu, `\'`, `'`)
			chemin := strings.SplitN(requete[fin+len(marque):], "'", 2)[0]
			if err := os.WriteFile(chemin, []byte(contenu), 0o644); err != nil {
				_, _ = w.Write([]byte("Erreur : " + err.Error()))
				return
			}
			_, _ = w.Write([]byte("Requete executee avec succes"))
			return
		}
		_ = r.ParseForm()
		if r.PostFormValue("pma_username") != "banc" || r.PostFormValue("pma_password") != "bancpass" {
			_, _ = w.Write([]byte(pageLogin))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "connecte", Value: "1"})
		_, _ = w.Write([]byte(pageConnectee))
	})
	return httptest.NewServer(mux)
}

func TestEcrirePma(t *testing.T) {
	dossier := t.TempDir() + "/"
	serveur := fauxPma(t)
	defer serveur.Close()
	charge := []byte("<?php echo 'x';")
	erreur := EcrirePmaAvec(context.Background(), serveur.URL+"/pma/", Identifiants{"banc", "bancpass"}, dossier, "nx_preuve.php", charge)
	if erreur != nil {
		t.Fatalf("ecriture: %v", erreur)
	}
	contenu, erreur := os.ReadFile(dossier + "nx_preuve.php")
	if erreur != nil {
		t.Fatalf("fichier absent: %v", erreur)
	}
	if string(contenu) != string(charge) {
		t.Fatalf("contenu inattendu: %s", contenu)
	}
}

func TestEcrirePmaRefus(t *testing.T) {
	dossier := t.TempDir() + "/"
	serveur := fauxPma(t)
	defer serveur.Close()
	erreur := EcrirePmaAvec(context.Background(), serveur.URL+"/pma/", Identifiants{"faux", "faux"}, dossier, "nx_preuve.php", []byte("x"))
	if erreur == nil {
		t.Fatal("identifiants refuses mais succes annonce")
	}
	if !strings.Contains(erreur.Error(), "identifiants") {
		t.Fatalf("erreur inattendue: %v", erreur)
	}
}

func TestEcrirePmaEchecSql(t *testing.T) {
	dossier := t.TempDir() + "/"
	mux := http.NewServeMux()
	mux.HandleFunc("/pma/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(pageConnectee))
	})
	mux.HandleFunc("/pma/index.php", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Erreur : File 'x' already exists"))
	})
	serveur := httptest.NewServer(mux)
	defer serveur.Close()
	erreur := EcrirePmaAvec(context.Background(), serveur.URL+"/pma/", Identifiants{"root", ""}, dossier, "nx_preuve.php", []byte("x"))
	if erreur == nil {
		t.Fatal("erreur SQL ignoree")
	}
}

func TestSupprimer(t *testing.T) {
	dossier := t.TempDir() + "/"
	_ = os.WriteFile(dossier+"nx_a.php", []byte("a"), 0o644)
	serveur := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = os.Remove(dossier + "nx_a.php")
		_ = os.Remove(dossier + NomNettoyeur)
		_, _ = w.Write([]byte("nx:2"))
	}))
	defer serveur.Close()
	if erreur := Supprimer(context.Background(), serveur.URL+"/nx_nettoyeur.php", ""); erreur != nil {
		t.Fatalf("suppression: %v", erreur)
	}
	if _, erreur := os.Stat(dossier + "nx_a.php"); !os.IsNotExist(erreur) {
		t.Fatal("fichier depose toujours present")
	}
}
