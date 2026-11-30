package jsintel_test

import (
	"net/url"
	"testing"

	"hydra/internal/jsintel"
)

func TestEndpointsConserveLaRequete(t *testing.T) {
	base, _ := url.Parse("https://cible.fr/")
	corps := []byte(`const a="/api/read.php?file=x"; const b="/api/plain";`)
	got := jsintel.Endpoints(corps)
	if len(got) != 2 {
		t.Fatalf("endpoints inattendus: %v", got)
	}
	trouve := false
	for _, endpoint := range got {
		if endpoint == "/api/read.php?file=x" {
			trouve = true
		}
	}
	if !trouve {
		t.Fatalf("requête perdue: %v", got)
	}
	_ = base
}
