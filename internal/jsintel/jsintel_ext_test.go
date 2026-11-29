package jsintel_test

import (
	"net/url"
	"strings"
	"testing"

	"hydra/internal/jsintel"
)

const page = `<html><script src="/app.js"></script>
<script src="https://cdn.exemple.fr/lib.js"></script>
<script src="https://autre.exemple.fr/a.js"></script>
<script src="https://trois.exemple.fr/b.js"></script>
<script src="https://quatre.exemple.fr/c.js"></script>
<script src="https://cinq.exemple.fr/d.js"></script></html>`

func base(t *testing.T) *url.URL {
	t.Helper()
	parsed, err := url.Parse("https://cible.exemple.fr/")
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestScriptsIgnorentExterneParDefaut(t *testing.T) {
	got := jsintel.Scripts([]byte(page), base(t))
	if len(got) != 1 || !strings.HasPrefix(got[0], "https://cible.exemple.fr/") {
		t.Fatalf("script externe retenu sans option: %v", got)
	}
}

func TestScriptsWithRetientExterne(t *testing.T) {
	got := jsintel.ScriptsWith([]byte(page), base(t), true)
	if len(got) != 5 {
		t.Fatalf("externes non retenus: %v", got)
	}
}

func TestScriptsWithPlafonneExterne(t *testing.T) {
	got := jsintel.ScriptsWith([]byte(page), base(t), true)
	externes := 0
	for _, script := range got {
		if !strings.Contains(script, "cible.exemple.fr") {
			externes++
		}
	}
	if externes != jsintel.MaxExternalScripts {
		t.Fatalf("plafond externe non respecté: %d", externes)
	}
}
