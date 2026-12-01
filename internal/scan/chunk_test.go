package scan

import "testing"

func TestChunkPathVite(t *testing.T) {
	if !chunkPath("/assets/index-D8eChPNO.js") {
		t.Fatal("bundle Vite non reconnu comme chunk")
	}
	if !chunkPath("/static/js/main.abc.js") {
		t.Fatal("chemin static non reconnu")
	}
	if chunkPath("/assets/logo.png") {
		t.Fatal("image classée comme chunk")
	}
}
