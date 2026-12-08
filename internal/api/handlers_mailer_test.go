package api

import "testing"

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

func TestJetonUnique(t *testing.T) {
	vus := make(map[string]bool, 200)
	for i := 0; i < 200; i++ {
		j := jeton()
		if len(j) != 16 {
			t.Fatalf("jeton de longueur %d: %q", len(j), j)
		}
		if vus[j] {
			t.Fatalf("jeton en double: %q", j)
		}
		vus[j] = true
	}
}

func TestValiderLienHoteAvecPort(t *testing.T) {
	if _, err := validerLien("http://exemple.fr/wp-abc.php", "exemple.fr:8080"); err != nil {
		t.Fatalf("hote avec port refuse: %v", err)
	}
	if _, err := validerLien("http://exemple.fr/wp-abc.php", "autre.fr:8080"); err == nil {
		t.Fatal("hote different accepte")
	}
	if _, err := validerLien("http://[::1]:9099/wp-abc.php", "[::1]:9099"); err != nil {
		t.Fatalf("ipv6 locale refusee: %v", err)
	}
}
