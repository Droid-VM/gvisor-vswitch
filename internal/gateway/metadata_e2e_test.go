package gateway_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/HuJK/gvisor-vswitch/internal/api"
	"github.com/HuJK/gvisor-vswitch/internal/manager"
	"github.com/HuJK/gvisor-vswitch/internal/switchcore"
)

// pp2 is one decoded PROXY v2 header (TCP over IPv4) and its TLVs.
type pp2 struct {
	src, dst net.TCPAddr
	tlvs     map[byte][]byte
}

func readPP2(t *testing.T, r io.Reader) pp2 {
	t.Helper()
	head := make([]byte, 16)
	if _, err := io.ReadFull(r, head); err != nil {
		t.Fatalf("read pp2 head: %v", err)
	}
	if !bytes.Equal(head[:12], []byte("\r\n\r\n\x00\r\nQUIT\n")) || head[12] != 0x21 || head[13] != 0x11 {
		t.Fatalf("bad pp2 head %x", head)
	}
	body := make([]byte, binary.BigEndian.Uint16(head[14:]))
	if _, err := io.ReadFull(r, body); err != nil {
		t.Fatalf("read pp2 body: %v", err)
	}
	out := pp2{
		src:  net.TCPAddr{IP: net.IP(body[0:4]), Port: int(binary.BigEndian.Uint16(body[8:]))},
		dst:  net.TCPAddr{IP: net.IP(body[4:8]), Port: int(binary.BigEndian.Uint16(body[10:]))},
		tlvs: map[byte][]byte{},
	}
	for rest := body[12:]; len(rest) >= 3; {
		n := int(binary.BigEndian.Uint16(rest[1:]))
		out.tlvs[rest[0]] = rest[3 : 3+n]
		rest = rest[3+n:]
	}
	return out
}

// A guest's connection to 169.254.169.254:80 reaches the host Unix socket
// behind a PROXY v2 header that names it, both through its default route and
// through an on-link 169.254.0.0/16 route (the gateway answers ARP for it).
func TestMetadataProxy(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "metadata.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	headers := make(chan pp2, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				headers <- readPP2(t, c)
				c.Write([]byte("instance-id: iid-test\n"))
			}(c)
		}
	}()

	m := manager.New()
	t.Cleanup(m.Close)
	if _, err := m.CreateGateway(api.GatewayRequest{
		VLAN:     100,
		IPv4:     &api.GatewayV4{Address: "10.0.99.2", PrefixLen: 24},
		Metadata: &api.GatewayMetadata{Address: "169.254.169.254:80", Socket: socket},
	}); err != nil {
		t.Fatalf("CreateGateway: %v", err)
	}
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0x99, 0x01}
	v := newVM(t, m.Switch(), "vm1", mac, "10.0.99.100/24", "10.0.99.2")
	if err := m.Switch().AddPort(v, switchcore.PortAttrs{VLAN: 100}); err != nil {
		t.Fatal(err)
	}

	fetch := func(what string) {
		t.Helper()
		conn, err := v.dialTCP("169.254.169.254", 80)
		if err != nil {
			t.Fatalf("%s: guest dial: %v", what, err)
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		reply, _ := io.ReadAll(conn)
		if string(reply) != "instance-id: iid-test\n" {
			t.Fatalf("%s: guest read %q", what, reply)
		}
		select {
		case h := <-headers:
			if !h.src.IP.Equal(net.IPv4(10, 0, 99, 100)) || !h.dst.IP.Equal(net.IPv4(169, 254, 169, 254)) || h.dst.Port != 80 {
				t.Fatalf("%s: header names %v -> %v", what, h.src, h.dst)
			}
			if !bytes.Equal(h.tlvs[0xE0], mac) {
				t.Fatalf("%s: guest MAC TLV %x, want %x", what, h.tlvs[0xE0], mac)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no header reached the host socket", what)
		}
	}
	fetch("default route")

	// On-link 169.254.0.0/16: the guest resolves 169.254.169.254 itself.
	linkLocal, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{169, 254, 0, 0}), tcpip.MaskFromBytes([]byte{255, 255, 0, 0}))
	local, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{10, 0, 99, 0}), tcpip.MaskFromBytes([]byte{255, 255, 255, 0}))
	v.stk.SetRouteTable([]tcpip.Route{
		{Destination: linkLocal, NIC: 1},
		{Destination: local, NIC: 1},
		{Destination: header.IPv4EmptySubnet, Gateway: tcpip.AddrFrom4([4]byte{10, 0, 99, 2}), NIC: 1},
	})
	fetch("on-link route")
}
