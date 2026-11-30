package gateway

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// MetadataConfig hands guest connections to one virtual address (cloud-init's
// 169.254.169.254:80) to a host Unix socket, prefixed with a PROXY protocol v2
// header that names the guest: its address, and in custom TLVs the MAC the
// gateway saw it use and the switch port its DHCP lease is on. The address is
// answered on ARP like a gateway address, so an on-link guest reaches it too.
type MetadataConfig struct {
	Address netip.AddrPort // IPv4
	Socket  string         // host Unix stream socket
}

// PROXY protocol v2 custom TLVs (PP2_TYPE_MIN_CUSTOM .. PP2_TYPE_MAX_CUSTOM).
const (
	PP2TypeGuestMAC  = 0xE0 // 6 bytes: the source MAC in the gateway's neighbour table
	PP2TypeGuestPort = 0xE1 // the switch port of the guest's DHCPv4 lease, when its MAC agrees
)

var pp2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// EncodePP2 builds a PROXY protocol v2 PROXY header for a TCP-over-IPv4
// connection from src to dst, followed by the given TLVs (type, value).
func EncodePP2(src, dst netip.AddrPort, tlvs [][2][]byte) ([]byte, error) {
	if !src.Addr().Is4() || !dst.Addr().Is4() {
		return nil, fmt.Errorf("pp2: only IPv4 addresses are encoded")
	}
	body := make([]byte, 0, 12+16)
	s4, d4 := src.Addr().As4(), dst.Addr().As4()
	body = append(body, s4[:]...)
	body = append(body, d4[:]...)
	body = binary.BigEndian.AppendUint16(body, src.Port())
	body = binary.BigEndian.AppendUint16(body, dst.Port())
	for _, tlv := range tlvs {
		if len(tlv[0]) != 1 || len(tlv[1]) > 0xFFFF {
			return nil, fmt.Errorf("pp2: bad TLV")
		}
		body = append(body, tlv[0][0])
		body = binary.BigEndian.AppendUint16(body, uint16(len(tlv[1])))
		body = append(body, tlv[1]...)
	}
	if len(body) > 0xFFFF {
		return nil, fmt.Errorf("pp2: header too long")
	}
	out := make([]byte, 0, 16+len(body))
	out = append(out, pp2Signature...)
	out = append(out, 0x21, 0x11) // version 2, PROXY; AF_INET, STREAM
	out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...), nil
}

// metadataTCP wraps the gateway's TCP forwarder handler: connections to the
// metadata address are proxied to the host socket, everything else goes to
// next (forward rules and transparent routing).
func (g *Gateway) metadataTCP(next func(*tcp.ForwarderRequest)) func(*tcp.ForwarderRequest) {
	cfg := g.cfg.Metadata
	addr := tcpip.AddrFrom4(cfg.Address.Addr().As4())
	return func(r *tcp.ForwarderRequest) {
		id := r.ID()
		if id.LocalAddress != addr || id.LocalPort != cfg.Address.Port() {
			next(r)
			return
		}
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		conn := gonet.NewTCPConn(&wq, ep)
		src := netip.AddrPortFrom(netip.AddrFrom4(id.RemoteAddress.As4()), id.RemotePort)
		go g.serveMetadata(conn, src, cfg)
	}
}

func (g *Gateway) serveMetadata(guest net.Conn, src netip.AddrPort, cfg *MetadataConfig) {
	defer guest.Close()
	var tlvs [][2][]byte
	mac := g.neighbourMAC(src.Addr())
	if mac != nil {
		tlvs = append(tlvs, [2][]byte{{PP2TypeGuestMAC}, mac})
		if port := g.leasePort(src.Addr(), mac); port != "" {
			tlvs = append(tlvs, [2][]byte{{PP2TypeGuestPort}, []byte(port)})
		}
	}
	header, err := EncodePP2(src, cfg.Address, tlvs)
	if err != nil {
		return
	}
	host, err := net.DialTimeout("unix", cfg.Socket, 5*time.Second)
	if err != nil {
		return
	}
	defer host.Close()
	if _, err := host.Write(header); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		io.Copy(host, guest)
		if c, ok := host.(*net.UnixConn); ok {
			c.CloseWrite()
		}
	}()
	io.Copy(guest, host)
	guest.Close()
	wg.Wait()
}

// neighbourMAC is the link address the gateway's netstack resolved for ip:
// the guest announced it in its own ARP traffic before the connection.
func (g *Gateway) neighbourMAC(ip netip.Addr) net.HardwareAddr {
	entries, err := g.stk.Neighbors(nicID, header.IPv4ProtocolNumber)
	if err != nil {
		return nil
	}
	want := tcpip.AddrFrom4(ip.As4())
	for _, e := range entries {
		if e.Addr == want && len(e.LinkAddr) == 6 {
			return net.HardwareAddr(append([]byte(nil), []byte(e.LinkAddr)...))
		}
	}
	return nil
}

// leasePort is the switch port of ip's DHCPv4 lease when the lease's MAC is
// the one the gateway saw; otherwise empty.
func (g *Gateway) leasePort(ip netip.Addr, mac net.HardwareAddr) string {
	if g.dhcp4 == nil {
		return ""
	}
	for _, lease := range g.dhcp4.Leases() {
		if lease.IP != ip {
			continue
		}
		if leaseMAC, err := net.ParseMAC(lease.MAC); err == nil && leaseMAC.String() == mac.String() {
			return lease.PortID
		}
	}
	return ""
}
