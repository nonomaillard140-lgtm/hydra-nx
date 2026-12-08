package scan

import (
	"testing"

	"hydra/internal/extract"
)

func TestFtpPair(t *testing.T) {
	findings := []extract.Finding{
		{Service: "ftp", Variable: "FTP_USER", Value: "u"},
		{Service: "ftp", Variable: "FTP_PASS", Value: "s"},
	}
	hote, user, secret, ok := ftpPair(findings, "defaut.tld")
	if !ok || hote != "defaut.tld" || user != "u" || secret != "s" {
		t.Fatalf("paire incomplete: %q %q %q %v", hote, user, secret, ok)
	}
	findings = append(findings, extract.Finding{Service: "ftp", Variable: "FTP_HOST", Value: "ftp.tld"})
	if hote, _, _, _ := ftpPair(findings, "defaut.tld"); hote != "ftp.tld" {
		t.Fatalf("hote explicite ignore: %q", hote)
	}
	if _, _, _, ok := ftpPair([]extract.Finding{{Service: "ftp", Variable: "FTP_USER", Value: "u"}}, "x"); ok {
		t.Fatal("paire sans secret acceptee")
	}
	if _, _, _, ok := ftpPair([]extract.Finding{{Service: "smtp", Variable: "FTP_USER", Value: "u"}}, "x"); ok {
		t.Fatal("service etranger accepte")
	}
}

func TestCpanelPair(t *testing.T) {
	findings := []extract.Finding{
		{Service: "cpanel", Variable: "CPANEL_LOGIN", Value: "u"},
		{Service: "cpanel", Variable: "CPANEL_PASS", Value: "s"},
		{Service: "cpanel", Variable: "CPANEL_SERVER", Value: "cp.tld"},
	}
	hote, user, secret, ok := cpanelPair(findings, "defaut.tld")
	if !ok || hote != "cp.tld" || user != "u" || secret != "s" {
		t.Fatalf("paire incomplete: %q %q %q %v", hote, user, secret, ok)
	}
	if _, _, _, ok := cpanelPair([]extract.Finding{{Service: "cpanel", Variable: "CPANEL_PASS", Value: "s"}}, "x"); ok {
		t.Fatal("paire sans utilisateur acceptee")
	}
}
