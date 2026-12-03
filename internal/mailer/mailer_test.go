package mailer

import (
	"net/url"
	"strings"
	"testing"

	"hydra/internal/addons"
)

func TestSignature(t *testing.T) {
	if !Signature([]byte("ERROR: missing")) {
		t.Fatal("réponse courte d'un script non reconnue")
	}
	if !Signature([]byte(`<form><input name="to"><input name="subject"></form>`)) {
		t.Fatal("formulaire d'envoi non reconnu")
	}
	if Signature([]byte("<!doctype html><html>page quelconque</html>")) {
		t.Fatal("page ordinaire acceptée")
	}
}

func TestProtege(t *testing.T) {
	if !Protege([]byte(`<form><input type="password" name="pass"></form>`)) {
		t.Fatal("formulaire protégé non reconnu")
	}
	if Protege([]byte(`<form><input name="to"></form>`)) {
		t.Fatal("formulaire libre classé protégé")
	}
}

func TestLienAvecMotDePasse(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "exemple.tld"}
	lien := Lien(base, "/index.php", "a@b.tld", "c@d.tld", "sujet test", "corps", "secret")
	if !strings.Contains(lien, "pass=secret") || !strings.Contains(lien, "to=a%40b.tld") {
		t.Fatalf("lien inattendu: %s", lien)
	}
}

func TestVerdict(t *testing.T) {
	if statut, _ := Verdict([]byte("SENT")); statut != addons.StatusValid {
		t.Fatal("envoi accepté non reconnu")
	}
	if statut, motif := Verdict([]byte("ERROR: mail")); statut != addons.StatusRejected || !strings.Contains(motif, "mail") {
		t.Fatalf("erreur mal classée: %s %s", statut, motif)
	}
}

func TestChargeUtile(t *testing.T) {
	corps := string(Charge("motdepassetest"))
	if !strings.Contains(corps, "mail(") || strings.Contains(corps, "__HASH__") || !strings.Contains(corps, "smtp_envoyer") {
		t.Fatal("charge utile incorrecte")
	}
}

func TestMotDePasse(t *testing.T) {
	premier, second := MotDePasse(), MotDePasse()
	if len(premier) != 16 || premier == second {
		t.Fatalf("secret inattendu: %q %q", premier, second)
	}
}
