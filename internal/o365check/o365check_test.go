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
