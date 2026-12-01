package fuzz

import "testing"

func TestReference200Acceptee(t *testing.T) {
	base := Response{Status: 200, Body: []byte("page d'accueil du site, contenu quelconque")}
	candidat := Response{Status: 200, Body: []byte("STRIPE_SECRET_KEY=sk_live_banc\nDB_PASSWORD=motdepasse")}
	if !Compare(base, candidat).Divergent {
		t.Fatal("exposition non retenue avec une référence 200")
	}
	identique := Response{Status: 200, Body: []byte("page d'accueil du site, contenu quelconque")}
	if Compare(base, identique).Divergent {
		t.Fatal("corps identique accepté comme divergence")
	}
}

func TestReference403ToujoursValide(t *testing.T) {
	base := Response{Status: 403, Body: []byte("forbidden")}
	candidat := Response{Status: 200, Body: []byte("contenu exposé suffisamment long pour compter")}
	if !Compare(base, candidat).Divergent {
		t.Fatal("référence 403 cassée")
	}
}
