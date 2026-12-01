package ajs

import (
	"testing"

	"hydra/internal/extract"
)

func TestDebugInline(t *testing.T) {
	page := []byte(`<script>angular.module('caisse', []).constant('cle','Zx7Kq2Wm9Pt4Rv8Ln3Bd6Fh1Jc5Gs0aQ');</script>`)
	blocs := Inline(page)
	t.Logf("blocs=%d", len(blocs))
	if len(blocs) == 0 {
		t.Fatal("aucun bloc")
	}
	exposure, ok := extract.Detect("/", blocs[0])
	t.Logf("ok=%v confiance=%d findings=%d", ok, exposure.Confidence, len(exposure.Findings))
}
