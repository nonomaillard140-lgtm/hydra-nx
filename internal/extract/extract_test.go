package extract

import (
	"strings"
	"testing"
)

func TestParseEnvRedactsAndHashes(t *testing.T) {
	raw := []byte("# comment\nDB_PASSWORD=super-secret-value\nSTRIPE_SECRET_KEY=sk_live_123456789012345678\nAPP_NAME=hydra\nexport MAIL_USERNAME=\"mailer@hydra.internal\"\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
	findings := ParseEnv(raw)
	if len(findings) != 3 {
		t.Fatalf("nombre de constats inattendu: %v", findings)
	}
	for _, finding := range findings {
		if finding.ValueHash == "" || !strings.Contains(finding.Redacted, "<redacted>") || strings.Contains(finding.Redacted, "super-secret") || strings.Contains(finding.Redacted, "123456789") {
			t.Fatalf("valeur insuffisamment rédigée: %+v", finding)
		}
	}
	if findings[1].Service == "generic" && findings[1].Variable == "MAIL_USERNAME" {
		t.Fatal("service SMTP non classé")
	}
}

func TestWPSourceMapAndGit(t *testing.T) {
	wp := ParseWPConfig([]byte(`define('DB_PASSWORD', 'private-value'); define('AUTH_KEY', 'another-private-key');`))
	if len(wp) != 2 || strings.Contains(wp[0].Redacted, "private") {
		t.Fatalf("wp-config non rédigé: %v", wp)
	}
	sources, ok := ParseSourceMap([]byte(`{"version":3,"sources":["src/app.ts"],"sourcesContent":["secret"]}`))
	if !ok || len(sources) != 1 {
		t.Fatal("source map valide non reconnue")
	}
	if _, ok := ParseGitHEAD([]byte("ref: refs/heads/main\n")); !ok {
		t.Fatal("HEAD Git valide non reconnu")
	}
}

func TestDetectAndEntropy(t *testing.T) {
	exposure, ok := Detect("/.env", []byte("DB_PASSWORD=super-secret-value"))
	if !ok || exposure.Vuln != "env_exposure" || len(exposure.Findings) != 1 {
		t.Fatalf("exposition env non détectée: %+v", exposure)
	}
	if ShannonEntropy("aaaaaaaaaaaaaaaa") >= 1 || ShannonEntropy("aB3dE5gH7jK9mN1pQ4rS6tU8vW0xY2z") < 4 {
		t.Fatal("calcul d'entropie incohérent")
	}
	if !IsPublicExample("AKIAIOSFODNN7EXAMPLE") || IsPublicExample("real-private-value") {
		t.Fatal("liste noire d'exemples incorrecte")
	}
}

func TestIdentifiantsAzureConserves(t *testing.T) {
	corps := []byte("AZURE_TENANT_ID=locataire-banc\nAZURE_CLIENT_ID=11111111-1111-1111-1111-111111111111\nAZURE_CLIENT_SECRET=fauxsecretfauxsecretfauxsecret12\n")
	findings := ParseEnv(corps)
	if len(findings) != 3 {
		t.Fatalf("identifiants perdus: %d", len(findings))
	}
}

func TestIdentifiantUtilisateurConserve(t *testing.T) {
	findings := ParseEnv([]byte("O365_USER=banc-inexistant@exemple.invalid\nO365_PASSWORD=FauxMotDePasse123\n"))
	if len(findings) != 2 {
		t.Fatalf("identifiant perdu: %d", len(findings))
	}
}

func TestEnvRetientFTPetCPanel(t *testing.T) {
	corps := []byte("FTP_HOST=ftp.acme.fr\nFTP_USER=u\nFTP_PASS=p\nCPANEL_HOST=c.acme.fr\nCPANEL_USER=u2\nCPANEL_PASS=p2\n")
	vus := map[string]bool{}
	for _, f := range ParseEnv(corps) {
		vus[f.Variable] = true
	}
	for _, nom := range []string{"FTP_HOST", "FTP_USER", "FTP_PASS", "CPANEL_HOST", "CPANEL_USER", "CPANEL_PASS"} {
		if !vus[nom] {
			t.Errorf("%s perdu par le filtre", nom)
		}
	}
}

func TestWPConfigRetientFTP(t *testing.T) {
	corps := []byte("define('FTP_HOST','ftp.acme.fr'); define('FTP_USER','u'); define('FTP_PASS','p');")
	vus := map[string]bool{}
	for _, f := range ParseWPConfig(corps) {
		vus[f.Variable] = true
	}
	if !vus["FTP_HOST"] || !vus["FTP_PASS"] {
		t.Fatalf("constantes FTP perdues: %v", vus)
	}
}
