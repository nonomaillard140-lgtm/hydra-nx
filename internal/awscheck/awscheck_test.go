package awscheck_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hydra/internal/addons"
	"hydra/internal/awscheck"
)

func withServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	previous := awscheck.Endpoint
	awscheck.Endpoint = server.URL
	t.Cleanup(func() {
		awscheck.Endpoint = previous
		server.Close()
	})
}

func TestValidateActiveKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIA") {
			t.Errorf("signature absente: %q", r.Header.Get("Authorization"))
		}
		io.WriteString(w, "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/lab</Arn><UserId>AIDAEXAMPLE</UserId><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>")
	})
	result, err := awscheck.Validate(context.Background(), "AKIAEXAMPLEKEY", strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusValid || !strings.Contains(result.Scope, "123456789012") {
		t.Fatalf("clé active non reconnue: %+v", result)
	}
}

func TestValidateRejectedKey(t *testing.T) {
	withServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, "<ErrorResponse><Error><Code>InvalidClientTokenId</Code><Message>clé inconnue</Message></Error></ErrorResponse>")
	})
	result, err := awscheck.Validate(context.Background(), "AKIAREVOKED", strings.Repeat("b", 40))
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != addons.StatusRejected || !strings.Contains(result.Reason, "InvalidClientTokenId") {
		t.Fatalf("refus non reconnu: %+v", result)
	}
}

func TestValidateRejectsMalformed(t *testing.T) {
	if _, err := awscheck.Validate(context.Background(), "AKIA", "court"); err == nil {
		t.Fatal("secret trop court accepté")
	}
	if _, err := awscheck.Validate(context.Background(), "XXXX", strings.Repeat("a", 40)); err == nil {
		t.Fatal("identifiant inattendu accepté")
	}
}
