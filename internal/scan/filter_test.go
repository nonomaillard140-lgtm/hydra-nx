package scan

import (
	"testing"

	"hydra/internal/extract"
)

func TestFilterFindingsGardeDeuxGeneriques(t *testing.T) {
	exposition := extract.Exposure{Findings: []extract.Finding{
		{Service: "generic"}, {Service: "generic"}, {Service: "generic"},
		{Service: "stripe"},
	}}
	got, keep := FilterFindings(exposition, true)
	if !keep || len(got.Findings) != 3 {
		t.Fatalf("plafond inattendu: %d", len(got.Findings))
	}
	if got.Findings[2].Service != "stripe" {
		t.Fatal("finding typé perdu")
	}
}

func TestFilterFindingsHorsChunk(t *testing.T) {
	exposition := extract.Exposure{Findings: []extract.Finding{{Service: "generic"}, {Service: "generic"}, {Service: "generic"}}}
	got, keep := FilterFindings(exposition, false)
	if !keep || len(got.Findings) != 3 {
		t.Fatalf("filtre appliqué hors chunk: %d", len(got.Findings))
	}
}
