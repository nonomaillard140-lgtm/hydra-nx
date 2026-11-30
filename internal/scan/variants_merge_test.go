package scan

import "testing"

func TestMergeVariantsDedoublonne(t *testing.T) {
	got := mergeVariants([]string{"/.env", "/.ENV"}, []string{"/.env", "/.env/"})
	if len(got) != 3 {
		t.Fatalf("doublons conservés: %v", got)
	}
	if got[0] != "/.env" || got[1] != "/.ENV" || got[2] != "/.env/" {
		t.Fatalf("ordre modifié: %v", got)
	}
}

func TestMergeVariantsPlafonne(t *testing.T) {
	calculated := make([]string, 40)
	for i := range calculated {
		calculated[i] = "/chemin" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	if got := mergeVariants(calculated, nil); len(got) != MaxVariants {
		t.Fatalf("plafond non respecté: %d", len(got))
	}
}

func TestMergeVariantsIgnoreVide(t *testing.T) {
	if got := mergeVariants([]string{""}, []string{""}); len(got) != 0 {
		t.Fatalf("variantes vides conservées: %v", got)
	}
}
