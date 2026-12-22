package gateway

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// ProxyConfig configures transparent outbound TCP proxying through a host
// SOCKS5 or HTTP CONNECT proxy (e.g. Clash / V2Ray / Sing-box on 127.0.0.1:7890) (#58).
type ProxyConfig struct {
	Type     string // "socks5" or "http"
	Address  string // host:port
	Username string
	Password string
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// dialViaProxy dials target (ip:port) through the configured SOCKS5 or HTTP CONNECT proxy.
func dialViaProxy(ctx context.Context, cfg *ProxyConfig, target netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", cfg.Address)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	switch strings.ToLower(cfg.Type) {
	case "socks5":
		if err := socks5Handshake(conn, cfg.Username, cfg.Password, target); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case "http":
		br, err := httpConnectHandshake(conn, cfg.Username, cfg.Password, target)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported proxy type %q", cfg.Type)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socks5Handshake(conn net.Conn, user, pass string, target netip.AddrPort) error {
	useAuth := user != "" || pass != ""
	var greet []byte
	if useAuth {
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greet = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greet); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks5: bad version %d", resp[0])
	}
	if resp[1] == 0x02 {
		if len(user) > 255 || len(pass) > 255 {
			return fmt.Errorf("socks5: credentials too long")
		}
		buf := make([]byte, 0, 3+len(user)+len(pass))
		buf = append(buf, 0x01, byte(len(user)))
		buf = append(buf, user...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, pass...)
		if _, err := conn.Write(buf); err != nil {
			return err
		}
		var aresp [2]byte
		if _, err := io.ReadFull(conn, aresp[:]); err != nil {
			return err
		}
		if aresp[1] != 0x00 {
			return fmt.Errorf("socks5: authentication rejected (status %d)", aresp[1])
		}
	} else if resp[1] != 0x00 {
		return fmt.Errorf("socks5: no acceptable auth method (%d)", resp[1])
	}

	var req []byte
	addr := target.Addr().Unmap()
	if addr.Is4() {
		ip4 := addr.As4()
		req = make([]byte, 0, 10)
		req = append(req, 0x05, 0x01, 0x00, 0x01)
		req = append(req, ip4[:]...)
	} else {
		ip6 := addr.As16()
		req = make([]byte, 0, 22)
		req = append(req, 0x05, 0x01, 0x00, 0x04)
		req = append(req, ip6[:]...)
	}
	req = binary.BigEndian.AppendUint16(req, target.Port())
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return fmt.Errorf("socks5: connect failed (rep=%d)", hdr[1])
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return err
		}
		skip = int(l[0]) + 2
	default:
		return fmt.Errorf("socks5: unknown atyp %d", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		return err
	}
	return nil
}

func httpConnectHandshake(conn net.Conn, user, pass string, target netip.AddrPort) (*bufio.Reader, error) {
	hostPort := net.JoinHostPort(target.Addr().Unmap().String(), strconv.Itoa(int(target.Port())))
	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(hostPort)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(hostPort)
	sb.WriteString("\r\n")
	if user != "" || pass != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		sb.WriteString("Proxy-Authorization: Basic ")
		sb.WriteString(cred)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http proxy CONNECT failed: %s", resp.Status)
	}
	return br, nil
}

// proxyTCP wraps the gateway's TCP forwarder handler so outbound guest TCP
// connections are transparently dialled through the configured SOCKS5/HTTP proxy.
func (g *Gateway) proxyTCP(next func(*tcp.ForwarderRequest)) func(*tcp.ForwarderRequest) {
	cfg := g.cfg.Proxy
	var gw4, gw6 tcpip.Address
	if g.cfg.IPv4 != nil {
		gw4 = tcpip.AddrFromSlice(g.cfg.IPv4.Address.To4())
	}
	if g.cfg.IPv6 != nil {
		gw6 = tcpip.AddrFromSlice(g.cfg.IPv6.Address.To16())
	}
	return func(r *tcp.ForwarderRequest) {
		id := r.ID()
		// Traffic addressed to the gateway itself (e.g. DNS proxy or port forwards) stays on next.
		if (gw4.Len() > 0 && id.LocalAddress == gw4) || (gw6.Len() > 0 && id.LocalAddress == gw6) {
			next(r)
			return
		}
		dstAddr, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok || dstAddr.IsLoopback() || dstAddr.IsLinkLocalUnicast() || dstAddr.IsMulticast() {
			next(r)
			return
		}
		target := netip.AddrPortFrom(dstAddr, id.LocalPort)
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		guestConn := gonet.NewTCPConn(&wq, ep)
		go func() {
			defer guestConn.Close()
			dialCtx, cancel := context.WithTimeout(g.ctx, 10*time.Second)
			up, err := dialViaProxy(dialCtx, cfg, target)
			cancel()
			if err != nil {
				return
			}
			defer up.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(up, guestConn)
				if tc, ok := up.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(guestConn, up)
				_ = guestConn.CloseWrite()
			}()
			wg.Wait()
		}()
	}
}
