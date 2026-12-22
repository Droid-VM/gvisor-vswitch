package gateway

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestDialViaProxy_SOCKS5AndHTTP(t *testing.T) {
	// 1. Mock SOCKS5 server requiring username/password auth
	s5ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s5ln.Close()
	go func() {
		c, err := s5ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var g [4]byte
		if _, err := io.ReadFull(c, g[:]); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02}) // choose user/pass
		var ah [2]byte
		if _, err := io.ReadFull(c, ah[:]); err != nil {
			return
		}
		u := make([]byte, ah[1])
		_, _ = io.ReadFull(c, u)
		var pl [1]byte
		_, _ = io.ReadFull(c, pl[:])
		p := make([]byte, pl[0])
		_, _ = io.ReadFull(c, p)
		if string(u) != "alice" || string(p) != "secret" {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
		var req [10]byte
		if _, err := io.ReadFull(c, req[:]); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
		_, _ = io.WriteString(c, "HELLO_SOCKS5")
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c1, err := dialViaProxy(ctx, &ProxyConfig{
		Type:     "socks5",
		Address:  s5ln.Addr().String(),
		Username: "alice",
		Password: "secret",
	}, netip.MustParseAddrPort("93.184.216.34:443"))
	if err != nil {
		t.Fatalf("socks5 dial failed: %v", err)
	}
	got1, _ := io.ReadAll(c1)
	_ = c1.Close()
	if string(got1) != "HELLO_SOCKS5" {
		t.Fatalf("expected HELLO_SOCKS5, got %q", string(got1))
	}

	// 2. Mock HTTP CONNECT proxy requiring Basic auth
	hln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hln.Close()
	go func() {
		c, err := hln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:pw"))
		if req.Method != http.MethodConnect || req.Header.Get("Proxy-Authorization") != want {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
			return
		}
		if !strings.HasPrefix(req.Host, "1.1.1.1:443") {
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nHELLO_HTTP")
	}()

	c2, err := dialViaProxy(ctx, &ProxyConfig{
		Type:     "http",
		Address:  hln.Addr().String(),
		Username: "bob",
		Password: "pw",
	}, netip.MustParseAddrPort("1.1.1.1:443"))
	if err != nil {
		t.Fatalf("http connect dial failed: %v", err)
	}
	got2, _ := io.ReadAll(c2)
	_ = c2.Close()
	if string(got2) != "HELLO_HTTP" {
		t.Fatalf("expected HELLO_HTTP, got %q", string(got2))
	}
}
