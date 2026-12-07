package sftp

import (
	"os"
	"testing"
)

const (
	hoteBanc        = "127.0.0.1"
	utilisateurBanc = "lab.securedosc.work"
	secretBanc      = "MotDePasseFtpBanc2026"
	fichierBanc     = "/home/lab.securedosc.work/public_html/essai-sftp.php"
)

func TestDeposerEtSupprimer(t *testing.T) {
	contenu := []byte("<?php echo 'x';")
	chemin, err := Deposer(hoteBanc, utilisateurBanc, secretBanc, "essai-sftp.php", contenu)
	if err != nil {
		t.Skipf("banc SFTP indisponible: %v", err)
	}
	if chemin != "/essai-sftp.php" {
		t.Fatalf("chemin inattendu: %s", chemin)
	}
	lu, err := os.ReadFile(fichierBanc)
	if err != nil {
		t.Fatalf("fichier absent: %v", err)
	}
	if string(lu) != string(contenu) {
		t.Fatalf("contenu inattendu: %q", lu)
	}
	if err := Supprimer(hoteBanc, utilisateurBanc, secretBanc, chemin); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fichierBanc); !os.IsNotExist(err) {
		t.Fatal("fichier non supprimé")
	}
}

func TestSecretRefuse(t *testing.T) {
	if _, err := Deposer(hoteBanc, utilisateurBanc, "faux-secret", "x.php", []byte("x")); err == nil {
		t.Fatal("secret invalide accepté")
	}
}
