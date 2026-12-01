package ajs

import (
	"os"
	"testing"
)

func TestRealPage(t *testing.T) {
	page, _ := os.ReadFile("/tmp/lab.html")
	t.Logf("present=%v blocs=%d taille=%d", Present(page), len(Inline(page)), len(page))
}
