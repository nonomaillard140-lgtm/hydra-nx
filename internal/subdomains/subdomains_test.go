package subdomains

import "testing"

func TestExtraire(t *testing.T) {
	body := []byte(`[{"name_value":"a.exemple.tld"},{"name_value":"*.exemple.tld"},{"name_value":"b.exemple.tld\na.exemple.tld"},{"name_value":"autre.tld"}]`)
	got := Extraire(body, "exemple.tld")
	if len(got) != 2 || got[0] != "a.exemple.tld" || got[1] != "b.exemple.tld" {
		t.Fatalf("noms inattendus: %v", got)
	}
}

func TestExtraireJsonInvalide(t *testing.T) {
	if got := Extraire([]byte("<html>"), "exemple.tld"); got != nil {
		t.Fatalf("réponse non JSON acceptée: %v", got)
	}
}

func TestDomaineNu(t *testing.T) {
	if !DomaineNu("exemple.tld") {
		t.Fatal("domaine nu refusé")
	}
	if DomaineNu("exemple.tld/path") || DomaineNu("github.com/a/b") || DomaineNu("1.2.3.4:80") {
		t.Fatal("cible non nue acceptée")
	}
}
