package subdomains

import (
	"encoding/json"
	"sort"
	"strings"
)

// Max borne les sous-domaines retenus par domaine.
const Max = 15

// Extraire lit la réponse JSON du journal de transparence et renvoie les noms
// uniques du domaine, sans joker, triés.
func Extraire(body []byte, domaine string) []string {
	var entrees []struct {
		Nom string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &entrees); err != nil {
		return nil
	}
	domaine = strings.ToLower(strings.TrimSpace(domaine))
	suffixe := "." + domaine
	vus := make(map[string]bool)
	out := make([]string, 0, Max)
	for _, entree := range entrees {
		for _, ligne := range strings.Split(entree.Nom, "\n") {
			nom := strings.ToLower(strings.TrimSpace(ligne))
			nom = strings.TrimSuffix(nom, ".")
			nom = strings.TrimPrefix(nom, "*.")
			if nom == "" || nom == domaine || !strings.HasSuffix(nom, suffixe) {
				continue
			}
			if strings.Contains(nom, "*") || vus[nom] || len(nom) > 253 {
				continue
			}
			vus[nom] = true
			out = append(out, nom)
		}
	}
	sort.Strings(out)
	if len(out) > Max {
		out = out[:Max]
	}
	return out
}

// DomaineNu indique si la cible est un domaine sans chemin ni port.
func DomaineNu(cible string) bool {
	cible = strings.TrimSpace(cible)
	if cible == "" || strings.ContainsAny(cible, "/: ") {
		return false
	}
	return strings.Contains(cible, ".")
}
