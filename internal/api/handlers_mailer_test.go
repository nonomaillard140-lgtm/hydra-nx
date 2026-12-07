package api

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestValiderLien(t *testing.T) {
	cas := []struct {
		nom     string
		lien    string
		attendu bool
	}{
		{"valide", "https://exemple.fr/wp-abc.php?pass=x", true},
		{"sous-domaine", "https://www.exemple.fr/wp-abc.php", true},
		{"vide", "", false},
		{"relatif", "/wp-abc.php", false},
		{"sans chemin", "https://exemple.fr/", false},
		{"autre hote", "https://ailleurs.fr/wp-abc.php", false},
		{"ftp", "ftp://exemple.fr/wp-abc.php", false},
		{"port", "http://exemple.fr:8080/wp-abc.php", true},
	}
	for _, c := range cas {
		_, err := validerLien(c.lien, "exemple.fr")
		if (err == nil) != c.attendu {
			t.Errorf("%s: %q -> %v", c.nom, c.lien, err)
		}
	}
}

func TestParseVecteur(t *testing.T) {
	vecteur, page := parseVecteur("formulaire:/upload.php")
	if vecteur != "formulaire" || page != "/upload.php" {
		t.Fatalf("obtenu %q %q", vecteur, page)
	}
	vecteur, page = parseVecteur("ftp")
	if vecteur != "ftp" || page != "" {
		t.Fatalf("obtenu %q %q", vecteur, page)
	}
	vecteur, page = parseVecteur("")
	if vecteur != "" || page != "" {
		t.Fatalf("obtenu %q %q", vecteur, page)
	}
}

func TestSecretInteressant(t *testing.T) {
	for _, nom := range []string{"FTP_HOST", "FTP_PASS", "CPANEL_USER", "CPANEL_PASS"} {
		if !secretInteressant(nom) {
			t.Errorf("%s devrait etre retenu", nom)
		}
	}
	for _, nom := range []string{"DB_PASS", "AWS_SECRET", "SMTP_PASS", ""} {
		if secretInteressant(nom) {
			t.Errorf("%s ne devrait pas etre retenu", nom)
		}
	}
}

func TestVerrouSerialise(t *testing.T) {
	var v verrouParID
	var actifs, maximum int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			liberer := v.verrouiller(7)
			courant := atomic.AddInt32(&actifs, 1)
			for {
				vu := atomic.LoadInt32(&maximum)
				if courant <= vu || atomic.CompareAndSwapInt32(&maximum, vu, courant) {
					break
				}
			}
			atomic.AddInt32(&actifs, -1)
			liberer()
		}()
	}
	wg.Wait()
	if maximum != 1 {
		t.Fatalf("sections critiques simultanees: %d", maximum)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.entre) != 0 {
		t.Fatalf("entrees residuelles: %d", len(v.entre))
	}
}
