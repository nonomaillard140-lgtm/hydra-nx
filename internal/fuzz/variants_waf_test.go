package fuzz_test

import (
	"strings"
	"testing"

	"hydra/internal/fuzz"
)

func TestVariantsExtendedAjouteEncodages(t *testing.T) {
	got := fuzz.VariantsExtended("/.env")
	attendu := map[string]bool{
		"%2f%2e%65%6e%76": false,
		"//.env":          false,
		"/.ENV":           false,
		"/.env%20":        false,
		"/.env.":          false,
		"/.env;":          false,
	}
	for _, variante := range got {
		if _, ok := attendu[variante]; ok {
			attendu[variante] = true
		}
	}
	for variante, vu := range attendu {
		if !vu {
			t.Errorf("variante absente: %q", variante)
		}
	}
	if len(got) != len(unique(got)) {
		t.Errorf("doublons dans les variantes: %v", got)
	}
}

func TestVariantsExtendedHorsCheminSensible(t *testing.T) {
	if got := fuzz.VariantsExtended("/robots.txt"); len(got) != 1 {
		t.Fatalf("variantes inattendues: %v", got)
	}
}

func unique(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func TestEncodageIntegralNeCassePasLeChemin(t *testing.T) {
	for _, variante := range fuzz.VariantsExtended("/.env") {
		if strings.ContainsAny(variante, " \t\n") {
			t.Errorf("variante avec blanc: %q", variante)
		}
	}
}
