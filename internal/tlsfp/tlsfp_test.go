package tlsfp

import (
	"context"
	"crypto/tls"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestPoigneeDeMainReelle(t *testing.T) {
	conn, err := Dial(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Skipf("réseau indisponible: %v", err)
	}
	defer conn.Close()
	uconn, ok := conn.(*utls.UConn)
	if !ok {
		t.Fatalf("connexion inattendue: %T", conn)
	}
	if version := uconn.ConnectionState().Version; version != tls.VersionTLS13 {
		t.Fatalf("version négociée inattendue: %x", version)
	}
}
