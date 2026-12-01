package nvca

import "testing"

func TestProjetVercel(t *testing.T) {
	body := []byte(`{"projectId":"prj_9xK2mQ7pLr","orgId":"team_4vB8nZ1cTd"}`)
	indice, ok := Parse("/.vercel/project.json", body)
	if !ok || indice.Framework != "vercel" {
		t.Fatal("projet Vercel refusé")
	}
	if len(indice.Identifiants) != 2 {
		t.Fatalf("identifiants inattendus: %v", indice.Identifiants)
	}
}

func TestConfigNextVariables(t *testing.T) {
	body := []byte("module.exports = { env: { STRIPE_SECRET: process.env.STRIPE_SECRET, NEXT_PUBLIC_API: process.env.NEXT_PUBLIC_API } }")
	indice, ok := Parse("/next.config.js", body)
	if !ok || indice.Framework != "nextjs" {
		t.Fatal("configuration Next refusée")
	}
	if len(indice.Variables) != 2 {
		t.Fatalf("variables inattendues: %v", indice.Variables)
	}
}

func TestPageHtmlRefusee(t *testing.T) {
	body := []byte("<!doctype html><html><head><title>app</title></head><body>module.exports</body></html>")
	if _, ok := Parse("/next.config.js", body); ok {
		t.Fatal("page HTML acceptée comme configuration")
	}
}

func TestNetlify(t *testing.T) {
	body := []byte("[build]\n  command = \"npm run build\"\n[[redirects]]\n  from = \"/*\"\n  to = \"/index.html\"\n")
	indice, ok := Parse("/netlify.toml", body)
	if !ok || indice.Framework != "netlify" {
		t.Fatal("configuration Netlify refusée")
	}
}

func TestCheminInconnu(t *testing.T) {
	if _, ok := Parse("/robots.txt", []byte("User-agent: *")); ok {
		t.Fatal("chemin inconnu accepté")
	}
}
