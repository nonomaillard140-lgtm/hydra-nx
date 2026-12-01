package ggb

import "testing"

func TestParse(t *testing.T) {
	cas := []struct {
		cible    string
		provider string
		valide   bool
	}{
		{"github.com/acme/app", "github", true},
		{"https://github.com/acme/app.git", "github", true},
		{"https://gitlab.com/groupe/projet", "gitlab", true},
		{"git@github.com:acme/app.git", "github", true},
		{"bitbucket.org/acme/app/", "bitbucket", true},
		{"acme.example.com", "", false},
		{"github.com/acme", "", false},
	}
	for _, c := range cas {
		repo, ok := Parse(c.cible)
		if ok != c.valide {
			t.Fatalf("%q: validité %v", c.cible, ok)
		}
		if ok && repo.Provider != c.provider {
			t.Fatalf("%q: fournisseur %q", c.cible, repo.Provider)
		}
	}
}

func TestFiltrerRetientLaConfiguration(t *testing.T) {
	chemins := []string{"logo.png", ".env", "src/index.ts", "docker-compose.yml", "config/app.json", ".env"}
	got := Filtrer(chemins)
	if len(got) != 3 {
		t.Fatalf("fichiers retenus: %v", got)
	}
}

func TestFiltrerPlafonne(t *testing.T) {
	chemins := make([]string, 40)
	for i := range chemins {
		chemins[i] = "config/fichier" + string(rune('a'+i%26)) + ".yml"
	}
	if got := Filtrer(chemins); len(got) != MaxFiles {
		t.Fatalf("plafond non respecté: %d", len(got))
	}
}

func TestFiltrerExclutLesVerrous(t *testing.T) {
	got := Filtrer([]string{"package-lock.json", "yarn.lock", "app.min.js", ".env"})
	if len(got) != 1 || got[0] != ".env" {
		t.Fatalf("verrous conservés: %v", got)
	}
}

func TestFiltrerPrioriseLesEnv(t *testing.T) {
	got := Filtrer([]string{"config/app.json", "docker-compose.yml", "src/.env.local"})
	if len(got) == 0 || got[0] != "src/.env.local" {
		t.Fatalf("priorité inattendue: %v", got)
	}
}
