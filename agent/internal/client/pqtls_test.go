package client

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Agent (cấu hình TLS không đặt CurvePreferences, như New) mặc định đưa ra X25519MLKEM768
// (go.mod >= 1.24; go 1.22 thì Go tắt nó: tlsmlkem=0). Server ở đây chỉ nhận X25519MLKEM768.
func TestAgentOffersPostQuantumKEX(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	defer srv.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatalf("agent không đưa ra X25519MLKEM768: %v", err)
	}
	resp.Body.Close()
}
