package ggb

import (
	"net/url"
	"sort"
	"strings"
)

// MaxFiles borne les fichiers récupérés par dépôt.
const MaxFiles = 8

type Repo struct {
	Provider string
	Host     string
	Owner    string
	Name     string
}

var providers = map[string]string{
	"github.com":    "github",
	"gitlab.com":    "gitlab",
	"bitbucket.org": "bitbucket",
}

var exclus = []string{
	"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock",
	"cargo.lock", "poetry.lock", "gemfile.lock", ".min.js", ".map",
}

var interessants = []string{
	".env", "config", "credentials", "secret", "docker-compose", ".yml", ".yaml",
	".json", ".properties", ".ini", ".sh", ".pem", ".tfvars",
}

// Parse reconnaît une cible de type dépôt: hôte/owner/nom.
func Parse(target string) (Repo, bool) {
	brut := strings.TrimSpace(target)
	brut = strings.TrimPrefix(brut, "https://")
	brut = strings.TrimPrefix(brut, "http://")
	brut = strings.TrimSuffix(brut, ".git")
	brut = strings.TrimSuffix(brut, "/")
	if strings.Contains(brut, "@") {
		brut = brut[strings.Index(brut, "@")+1:]
		brut = strings.ReplaceAll(brut, ":", "/")
	}
	parties := strings.Split(brut, "/")
	if len(parties) < 3 {
		return Repo{}, false
	}
	provider, ok := providers[strings.ToLower(parties[0])]
	if !ok {
		return Repo{}, false
	}
	owner, nom := parties[1], parties[2]
	if owner == "" || nom == "" || len(nom) > 120 {
		return Repo{}, false
	}
	return Repo{Provider: provider, Host: strings.ToLower(parties[0]), Owner: owner, Name: nom}, true
}

// rang classe les fichiers par intérêt décroissant.
func rang(chemin string) int {
	lower := strings.ToLower(chemin)
	switch {
	case strings.HasPrefix(lower, ".env") || strings.Contains(lower, "/.env"):
		return 0
	case strings.Contains(lower, "credential") || strings.Contains(lower, "secret"):
		return 1
	case strings.Contains(lower, "config"):
		return 2
	case strings.Contains(lower, "docker-compose"):
		return 3
	}
	return 4
}

// Filtrer retient les fichiers de configuration, les plus intéressants d'abord.
func Filtrer(chemins []string) []string {
	candidats := make([]string, 0, len(chemins))
	seen := make(map[string]bool)
	for _, chemin := range chemins {
		lower := strings.ToLower(chemin)
		match := false
		for _, motif := range interessants {
			if strings.Contains(lower, motif) {
				match = true
				break
			}
		}
		for _, exclu := range exclus {
			if strings.HasSuffix(lower, exclu) {
				match = false
				break
			}
		}
		if !match || seen[chemin] || len(chemin) > 200 {
			continue
		}
		seen[chemin] = true
		candidats = append(candidats, chemin)
	}
	sort.SliceStable(candidats, func(i, j int) bool {
		if rang(candidats[i]) != rang(candidats[j]) {
			return rang(candidats[i]) < rang(candidats[j])
		}
		return len(candidats[i]) < len(candidats[j])
	})
	if len(candidats) > MaxFiles {
		candidats = candidats[:MaxFiles]
	}
	return candidats
}

// Echappe composant pour les API GitLab.
func Echappe(valeur string) string {
	return url.PathEscape(valeur)
}
