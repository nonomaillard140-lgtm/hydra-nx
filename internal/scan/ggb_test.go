package scan

import (
	"testing"

	"hydra/internal/ggb"
)

func TestRawURLGithub(t *testing.T) {
	lien, err := rawURL(ggb.Repo{Provider: "github", Owner: "acme", Name: "app"}, "main", "config/app.json")
	if err != nil {
		t.Fatal(err)
	}
	if lien != "https://raw.githubusercontent.com/acme/app/main/config/app.json" {
		t.Fatalf("URL inattendue: %s", lien)
	}
}

func TestRawURLGitlab(t *testing.T) {
	lien, err := rawURL(ggb.Repo{Provider: "gitlab", Owner: "groupe", Name: "projet"}, "main", ".env")
	if err != nil {
		t.Fatal(err)
	}
	if lien != "https://gitlab.com/api/v4/projects/groupe%2Fprojet/repository/files/.env/raw?ref=main" {
		t.Fatalf("URL inattendue: %s", lien)
	}
}

func TestRawURLFournisseurInconnu(t *testing.T) {
	if _, err := rawURL(ggb.Repo{Provider: "bitbucket", Owner: "a", Name: "b"}, "main", "x"); err == nil {
		t.Fatal("fournisseur non pris en charge accepté")
	}
}
