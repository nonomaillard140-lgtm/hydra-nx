package htaccess

import "testing"

func TestExecute(t *testing.T) {
	if !Execute([]byte("missing")) {
		t.Fatal("code execute pris pour du source")
	}
	if Execute([]byte("<?php echo 'x';")) {
		t.Fatal("source pris pour du code execute")
	}
	if Execute([]byte("  \n<?php")) {
		t.Fatal("source avec blancs initiaux accepte")
	}
}

func TestVariantes(t *testing.T) {
	if len(Variantes) < 2 {
		t.Fatalf("variantes insuffisantes: %d", len(Variantes))
	}
	for _, variante := range Variantes {
		if len(variante) == 0 {
			t.Fatal("variante vide")
		}
	}
}
