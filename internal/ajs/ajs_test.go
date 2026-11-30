package ajs

import "testing"

func TestPresent(t *testing.T) {
	if !Present([]byte(`<div ng-app="caisse"></div>`)) {
		t.Fatal("ng-app non reconnu")
	}
	if !Present([]byte(`angular.module('caisse', []);`)) {
		t.Fatal("module non reconnu")
	}
	if Present([]byte(`<div class="rien"></div>`)) {
		t.Fatal("page quelconque reconnue")
	}
}

func TestVersion(t *testing.T) {
	if got := Version([]byte(`<script src="/angular.min.js"></script><i>angular 1.7.9</i>`)); got != "1.7.9" {
		t.Fatalf("version inattendue: %q", got)
	}
	if got := Version([]byte(`rien`)); got != "" {
		t.Fatalf("version parasite: %q", got)
	}
}

func TestInlineIgnoreLesBlocsVides(t *testing.T) {
	page := []byte(`<script src="/a.js"></script><script>var k = "Zx7Kq2Wm9Pt4Rv8Ln3Bd6Fh1Jc5Gs0aQ";</script>`)
	got := Inline(page)
	if len(got) != 1 {
		t.Fatalf("blocs retenus: %d", len(got))
	}
}
