package httpx

import (
	"crypto/tls"
	"net"
	"testing"
)

// Server nhận trao đổi khóa lai hậu lượng tử X25519MLKEM768 (go.mod >= 1.24; go 1.22 thì Go tắt nó: tlsmlkem=0).
// Client chỉ đưa ra X25519MLKEM768: server không hỗ trợ thì bắt tay hỏng.
func TestServerAcceptsPostQuantumKEX(t *testing.T) {
	cfg, _, err := SelfSignedTLS()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	defer c.Close()
	if err := c.Handshake(); err != nil {
		t.Fatalf("server không nhận X25519MLKEM768: %v", err)
	}
}
