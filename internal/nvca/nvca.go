package nvca

import (
	"regexp"
	"strings"
)

// Candidats liste les fichiers de configuration de frameworks et d'hébergeurs
// dont l'exposition révèle la structure d'un projet.
var Candidats = []string{
	"/.vercel/project.json",
	"/vercel.json",
	"/netlify.toml",
	"/next.config.js",
	"/next.config.mjs",
	"/next.config.ts",
	"/nuxt.config.js",
	"/nuxt.config.ts",
	"/vite.config.js",
	"/vite.config.ts",
	"/astro.config.mjs",
	"/svelte.config.js",
	"/remix.config.js",
	"/webpack.config.js",
	"/angular.json",
}

// Indice décrit ce qu'une configuration exposée révèle.
type Indice struct {
	Framework    string
	Variables    []string
	Identifiants []string
}

const (
	maxVariables    = 12
	maxIdentifiants = 4
	maxTaille       = 256 * 1024
)

var (
	motifEnv     = regexp.MustCompile(`(?:process\.env|import\.meta\.env)\.([A-Za-z_][A-Za-z0-9_]*)`)
	motifDeclare = regexp.MustCompile(`(?m)^\s*([A-Z][A-Z0-9_]{2,})\s*[:=]`)
	motifId      = regexp.MustCompile(`"(?:projectId|orgId|site_id|siteId)"\s*:\s*"([A-Za-z0-9_\-]{6,})"`)
)

func signature(chemin string) (string, []string) {
	switch {
	case chemin == "/.vercel/project.json":
		return "vercel", []string{`"projectId"`, `"orgId"`}
	case chemin == "/vercel.json":
		return "vercel", []string{`"builds"`, `"rewrites"`, `"routes"`, `"functions"`, `"env"`, `"framework"`, `"crons"`}
	case chemin == "/netlify.toml":
		return "netlify", []string{"[build]", "[[redirects]]", "[[headers]]", "[[plugins]]"}
	case strings.HasPrefix(chemin, "/next.config."):
		return "nextjs", []string{"module.exports", "export default", "nextConfig"}
	case strings.HasPrefix(chemin, "/nuxt.config."):
		return "nuxt", []string{"export default", "defineNuxtConfig"}
	case strings.HasPrefix(chemin, "/vite.config."):
		return "vite", []string{"defineConfig", "export default"}
	case chemin == "/astro.config.mjs":
		return "astro", []string{"defineConfig", "export default"}
	case chemin == "/svelte.config.js":
		return "svelte", []string{"export default", "svelte"}
	case chemin == "/remix.config.js":
		return "remix", []string{"module.exports", "export default", "remix"}
	case chemin == "/webpack.config.js":
		return "webpack", []string{"module.exports", "webpack"}
	case chemin == "/angular.json":
		return "angular", []string{`"projects"`, `"architect"`}
	}
	return "", nil
}

// Parse retient un fichier de configuration plausible et en extrait les
// variables et identifiants exposés. Une page HTML de repli est refusée.
func Parse(chemin string, body []byte) (Indice, bool) {
	if len(body) == 0 || len(body) > maxTaille {
		return Indice{}, false
	}
	texte := string(body)
	debut := strings.TrimSpace(texte)
	if strings.HasPrefix(debut, "<") || strings.HasPrefix(debut, "<!doctype") {
		return Indice{}, false
	}
	framework, marqueurs := signature(chemin)
	if framework == "" {
		return Indice{}, false
	}
	trouve := false
	for _, marqueur := range marqueurs {
		if strings.Contains(texte, marqueur) {
			trouve = true
			break
		}
	}
	if !trouve {
		return Indice{}, false
	}
	indice := Indice{Framework: framework}
	indice.Variables = collecter(motifEnv, texte, maxVariables)
	for _, valeur := range collecter(motifDeclare, texte, maxVariables) {
		if !contient(indice.Variables, valeur) && len(indice.Variables) < maxVariables {
			indice.Variables = append(indice.Variables, valeur)
		}
	}
	indice.Identifiants = collecter(motifId, texte, maxIdentifiants)
	return indice, true
}

func collecter(motif *regexp.Regexp, texte string, plafond int) []string {
	out := make([]string, 0, plafond)
	for _, trouve := range motif.FindAllStringSubmatch(texte, -1) {
		valeur := trouve[1]
		if valeur == "" || contient(out, valeur) {
			continue
		}
		out = append(out, valeur)
		if len(out) >= plafond {
			break
		}
	}
	return out
}

func contient(liste []string, valeur string) bool {
	for _, item := range liste {
		if item == valeur {
			return true
		}
	}
	return false
}
