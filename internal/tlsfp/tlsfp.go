package tlsfp

import (
	"context"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Dial ouvre une connexion TLS dont la poignée de main imite un navigateur.
// L'ALPN est forcé sur HTTP/1.1 pour rester cohérent avec le transport.
func Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	dialeur := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	brut, err := dialeur.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	hote, _, err := net.SplitHostPort(addr)
	if err != nil {
		brut.Close()
		return nil, err
	}
	conn := utls.UClient(brut, &utls.Config{ServerName: hote, NextProtos: []string{"http/1.1"}}, utls.HelloChrome_Auto)
	if err := conn.HandshakeContext(ctx); err != nil {
		brut.Close()
		return nil, err
	}
	return conn, nil
}
