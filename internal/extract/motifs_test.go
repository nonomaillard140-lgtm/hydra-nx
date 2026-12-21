package extract

import "testing"

func TestParseMotifs(t *testing.T) {
	corps := []byte("const a='AKIAIOSFODNN7EXAMPLE'; const b='sk_live_51H8xYzAbCdEfGhIjKlMnOpQr'; const c='AKIAIOSFODNN7EXAMPLE';") // pragma: allowlist secret
	findings := ParseMotifs(corps)
	if len(findings) != 2 {
		t.Fatalf("doublon non filtre: %v", findings)
	}
	if findings[0].Service != "aws" {
		t.Fatalf("service inattendu: %s", findings[0].Service)
	}
}

func TestFiltreRemplissage(t *testing.T) {
	findings := ParseMotifs([]byte(`k = "sk_live_xxxxxxxxxxxxxxxxxxxxxxxx"`)) // pragma: allowlist secret
	if len(findings) != 0 {
		t.Fatalf("valeur de remplissage acceptee: %v", findings)
	}
}
