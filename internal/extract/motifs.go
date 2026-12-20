package extract

import "regexp"

type Motif struct {
	Service    string
	Confiance  int
	Expression *regexp.Regexp
}

var remplissage = regexp.MustCompile(`(?i)^(?:x{4,}|\.{4,}|\*{3,}|changeme|your|example|redacted|todo|sample|placeholder)`)

var motifs = []Motif{
	{"aws", 90, regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"stripe", 90, regexp.MustCompile(`sk_live_[0-9A-Za-z]{24,40}`)},
	{"sendgrid", 85, regexp.MustCompile(`SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`)},
	{"slack", 80, regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`)},
	{"github", 85, regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}`)},
	{"google", 80, regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
	{"jwt", 70, regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
}

func ParseMotifs(body []byte) []Finding {
	vus := map[string]bool{}
	findings := make([]Finding, 0)
	for _, motif := range motifs {
		for _, trouve := range motif.Expression.FindAllSubmatch(body, -1) {
			valeur := string(trouve[len(trouve)-1])
			if remplissage.MatchString(valeur) || ShannonEntropy(valeur) < 3.2 {
				continue
			}
			empreinte := fingerprint(valeur)
			if vus[empreinte] {
				continue
			}
			vus[empreinte] = true
			findings = append(findings, Finding{Service: motif.Service, Variable: motif.Service + "_key",
				Redacted: motif.Service + "=<redacted>", ValueHash: empreinte, Value: valeur})
		}
	}
	return findings
}
