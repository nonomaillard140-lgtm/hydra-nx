package mailer

import (
	"strings"
	"testing"
)

func TestEssais(t *testing.T) {
	liste := essais("abcdefgh")
	if len(liste) != 7 {
		t.Fatalf("nombre d'essais inattendu: %d", len(liste))
	}
	attendus := []string{"wp-abcdef.php", "wp-abcdef.phtml", "wp-abcdef.php5", "wp-abcdef.phar", "wp-abcdef.php.jpg"}
	for i, nom := range attendus {
		if liste[i].Nom != nom {
			t.Fatalf("essai %d: %q au lieu de %q", i, liste[i].Nom, nom)
		}
		if !strings.Contains(string(liste[i].Contenu), "<?php") {
			t.Fatalf("essai %d sans code PHP", i)
		}
	}
	for _, essai := range liste[5:] {
		if !strings.HasPrefix(string(essai.Contenu), "GIF89a") {
			t.Fatalf("essai %s sans en-tete GIF", essai.Nom)
		}
		if !strings.Contains(string(essai.Contenu), "<?php") {
			t.Fatalf("essai %s sans code PHP", essai.Nom)
		}
	}
}
