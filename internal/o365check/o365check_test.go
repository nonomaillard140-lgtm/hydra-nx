package o365check

import (
	"context"
	"strings"
	"testing"
)

func TestIdentifiantsMalFormes(t *testing.T) {
	if _, err := Validate(context.Background(), "sans-arobase", "motdepasse"); err == nil {
		t.Fatal("identifiant mal formé accepté")
	}
	if _, err := Validate(context.Background(), "a@b.tld", "x"); err == nil {
		t.Fatal("secret trop court accepté")
	}
}

func TestRefusReelMicrosoft(t *testing.T) {
	resultat, err := Validate(context.Background(), "banc-inexistant@exemple.invalid", "FauxMotDePasse123")
	if err != nil {
		t.Skipf("réseau SMTP indisponible: %v", err)
	}
	if resultat.Status == "" || !strings.Contains(strings.ToLower(resultat.Reason), "refuse") {
		t.Fatalf("verdict inattendu: %+v", resultat)
	}
}

func TestLoginAuthEnchaine(t *testing.T) {
	auth := loginAuth{user: "a@b.tld", pass: "secret"}
	if mecanisme, _, _ := auth.Start(nil); mecanisme != "LOGIN" {
		t.Fatalf("mécanisme inattendu: %s", mecanisme)
	}
	if valeur, _ := auth.Next([]byte("Username:"), true); string(valeur) != "a@b.tld" {
		t.Fatalf("utilisateur non transmis: %s", valeur)
	}
	if valeur, _ := auth.Next([]byte("Password:"), true); string(valeur) != "secret" {
		t.Fatalf("secret non transmis: %s", valeur)
	}
}

func TestLoginAuthEnchaine(t *testing.T) {
	auth := loginAuth{user: "a@b.tld", pass: "secret"}
	if mecanisme, _, _ := auth.Start(nil); mecanisme != "LOGIN" {
		t.Fatalf("mécanisme inattendu: %s", mecanisme)
	}
	if valeur, _ := auth.Next([]byte("Username:"), true); string(valeur) != "a@b.tld" {
		t.Fatalf("utilisateur non transmis: %s", valeur)
	}
	if valeur, _ := auth.Next([]byte("Password:"), true); string(valeur) != "secret" {
		t.Fatalf("secret non transmis: %s", valeur)
	}
}
