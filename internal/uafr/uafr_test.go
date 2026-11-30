package uafr

import (
	"net/url"
	"strings"
	"testing"
)

func TestCandidatesFiltreEtPlafonne(t *testing.T) {
	endpoints := []string{"/api/health", "/api/read", "/api/download", "/api/file/get", "/api/doc", "/api/view", "/api/page", "/api/media"}
	got := Candidates(endpoints)
	if len(got) != MaxCandidates {
		t.Fatalf("plafond non respecté: %v", got)
	}
	for _, endpoint := range got {
		if endpoint == "/api/health" {
			t.Fatalf("point d'entrée non lecteur retenu")
		}
	}
}

func TestCandidatesDedoublonne(t *testing.T) {
	if got := Candidates([]string{"/api/file", "/api/file"}); len(got) != 1 {
		t.Fatalf("doublon conservé: %v", got)
	}
}

func TestBuildSansRequete(t *testing.T) {
	base, _ := url.Parse("https://cible.fr/")
	got, err := Build(base, "/api/read", "file", "/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://cible.fr/api/read?file=%2Fetc%2Fpasswd" {
		t.Fatalf("URL inattendue: %s", got)
	}
}

func TestBuildAvecRequete(t *testing.T) {
	base, _ := url.Parse("https://cible.fr/")
	got, err := Build(base, "/api/read?id=3", "file", "../../etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "id=3&file=") {
		t.Fatalf("requête existante perdue: %s", got)
	}
}

func TestConfirm(t *testing.T) {
	if !Confirm([]byte("root:x:0:0:root:/root:/bin/bash\n")) {
		t.Fatal("contenu passwd non reconnu")
	}
	if Confirm([]byte("<html>nope</html>")) {
		t.Fatal("contenu quelconque accepté")
	}
}
