package scan

import (
	"testing"

	"hydra/internal/extract"
	"hydra/internal/ggb"
	"hydra/internal/score"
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

func TestRawURLBitbucket(t *testing.T) {
	lien, err := rawURL(ggb.Repo{Provider: "bitbucket", Owner: "acme", Name: "app"}, "main", ".env")
	if err != nil {
		t.Fatal(err)
	}
	if lien != "https://bitbucket.org/acme/app/raw/main/.env" {
		t.Fatalf("URL inattendue: %s", lien)
	}
}

func TestRawURLFournisseurInconnu(t *testing.T) {
	if _, err := rawURL(ggb.Repo{Provider: "sourcehut", Owner: "a", Name: "b"}, "main", "x"); err == nil {
		t.Fatal("fournisseur non pris en charge accepté")
	}
}

func TestGgbVulnPrefixe(t *testing.T) {
	if got := ggbVuln("env_exposure"); got != "ggb-env_exposure" {
		t.Fatalf("préfixe inattendu: %s", got)
	}
	if got := ggbVuln(""); got != "ggb-exposure" {
		t.Fatalf("repli inattendu: %s", got)
	}
}

func TestScoreConserveLePoidsGgb(t *testing.T) {
	direct := score.Score("env_exposure", "stripe", 2)
	depot := score.Score("ggb-env_exposure", "stripe", 2)
	if direct != depot {
		t.Fatalf("poids modifié: %+v contre %+v", direct, depot)
	}
}

func TestFiltreDepotPlafonneLesGeneriques(t *testing.T) {
	exposition := extract.Exposure{Findings: []extract.Finding{
		{Service: "generic"}, {Service: "generic"}, {Service: "generic"},
		{Service: "generic"}, {Service: "generic"}, {Service: "stripe"},
	}}
	got, keep := filtreDepot("config/app.json", exposition)
	if !keep || len(got.Findings) != 4 {
		t.Fatalf("plafond inattendu: %d", len(got.Findings))
	}
	if got.Findings[3].Service != "stripe" {
		t.Fatal("finding typé perdu")
	}
	complet, _ := filtreDepot(".env", exposition)
	if len(complet.Findings) != 6 {
		t.Fatalf(".env tronqué: %d", len(complet.Findings))
	}
}
