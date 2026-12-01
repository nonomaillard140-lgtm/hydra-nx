package scan

import (
	"context"
	"testing"
)

func TestResout(t *testing.T) {
	ctx := context.Background()
	if !resout(ctx, "localhost") {
		t.Fatal("localhost non résolu")
	}
	if resout(ctx, "hote-qui-n-existe-pas.invalid") {
		t.Fatal("nom inexistant accepté")
	}
}
