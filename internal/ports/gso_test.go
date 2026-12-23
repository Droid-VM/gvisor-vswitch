package ports

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

// tcpFrame builds an Ethernet frame with a TCP segment; checksums are left
// unset, as a guest with checksum offload leaves them.
func tcpFrame(v6, vlan bool, options, payload int, flags byte) (frame []byte, l3, l4 int) {
	frame = append(frame, 2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1)
	if vlan {
		frame = append(frame, 0x81, 0, 0, 7)
	}
	tcpLen := 20 + options + payload
	if v6 {
		frame = append(frame, 0x86, 0xdd)
		l3, l4 = len(frame), 40
		ip := make([]byte, 40)
		ip[0], ip[6], ip[7] = 0x60, 6, 64
		binary.BigEndian.PutUint16(ip[4:], uint16(tcpLen))
		copy(ip[8:], net.ParseIP("fd00::10"))
		copy(ip[24:], net.ParseIP("2001:db8::1"))
		frame = append(frame, ip...)
	} else {
		frame = append(frame, 8, 0)
		l3, l4 = len(frame), 20
		ip := make([]byte, 20)
		ip[0], ip[6], ip[8], ip[9] = 0x45, 0x40, 64, 6
		binary.BigEndian.PutUint16(ip[2:], uint16(20+tcpLen))
		binary.BigEndian.PutUint16(ip[4:], 0xfffe)
		copy(ip[12:], []byte{10, 77, 0, 10, 192, 0, 2, 1})
		frame = append(frame, ip...)
	}
	tcp := make([]byte, tcpLen)
	binary.BigEndian.PutUint16(tcp, 40000)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	binary.BigEndian.PutUint32(tcp[4:], 0xffffff00)
	tcp[12], tcp[13] = byte((20+options)/4)<<4, flags
	for i := 20 + options; i < tcpLen; i++ {
		tcp[i] = byte(i * 7)
	}
	return append(frame, tcp...), l3, l4
}

// plainSum is the textbook ones' complement sum, to check the fast one.
func plainSum(parts ...[]byte) uint16 {
	var sum uint32
	b := bytes.Join(parts, nil)
	if len(b)%2 == 1 {
		b = append(b, 0)
	}
	for i := 0; i < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}

func TestSegmentTCP(t *testing.T) {
	for _, c := range []struct {
		name             string
		v6, vlan         bool
		options, payload int
		mss, want        int
	}{
		{"ipv4", false, false, 12, 60001, 1448, 42},
		{"ipv6", true, false, 12, 40000, 1428, 29},
		{"vlan", false, true, 0, 14600, 1460, 10},
		{"one segment", false, false, 0, 100, 1460, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			frame, l3, l4 := tcpFrame(c.v6, c.vlan, c.options, c.payload, 0x10|tcpPsh|tcpFin|tcpCwr)
			headers := l3 + l4 + 20 + c.options
			segs := segmentTCP(frame, c.mss)
			if len(segs) != c.want {
				t.Fatalf("%d segments, want %d", len(segs), c.want)
			}
			var data []byte
			for i, s := range segs {
				ip, tcp := s[l3:], s[l3+l4:]
				if got := binary.BigEndian.Uint32(tcp[4:]); got != 0xffffff00+uint32(len(data)) {
					t.Fatalf("segment %d has sequence number %#x", i, got)
				}
				first, last := i == 0, i == len(segs)-1
				if f := tcp[13]; f&0x10 == 0 || (f&tcpCwr != 0) != first || (f&tcpFin != 0) != last || (f&tcpPsh != 0) != last {
					t.Fatalf("segment %d has flags %#x", i, f)
				}
				length := []byte{0, byte(ipProtoTCP), byte(len(tcp) >> 8), byte(len(tcp))}
				addresses := ip[12:20]
				if c.v6 {
					addresses = ip[8:40]
					if int(binary.BigEndian.Uint16(ip[4:])) != len(tcp) {
						t.Fatalf("segment %d has a wrong payload length", i)
					}
				} else {
					if int(binary.BigEndian.Uint16(ip[2:])) != len(ip) || binary.BigEndian.Uint16(ip[4:]) != 0xfffe+uint16(i) {
						t.Fatalf("segment %d has a wrong length or ID", i)
					}
					if plainSum(ip[:20]) != 0xffff {
						t.Fatalf("segment %d has a wrong IP checksum", i)
					}
				}
				if plainSum(addresses, length, tcp) != 0xffff {
					t.Fatalf("segment %d has a wrong TCP checksum", i)
				}
				data = append(data, s[headers:]...)
			}
			if !bytes.Equal(data, frame[headers:]) {
				t.Fatal("the segments do not carry the payload")
			}
		})
	}
}

func TestSegmentTCPRefuses(t *testing.T) {
	good, l3, _ := tcpFrame(false, false, 0, 5000, 0x10)
	change := func(at int, v byte) []byte {
		f := bytes.Clone(good)
		f[at] = v
		return f
	}
	for name, f := range map[string][]byte{
		"empty": nil, "cut": good[:3000], "udp": change(l3+9, 17), "fragment": change(l3+7, 1),
		"short ip header": change(l3, 0x41), "tcp header beyond the end": tcpHeaderOnly(), "arp": change(13, 6),
	} {
		if segs := segmentTCP(f, 1460); segs != nil {
			t.Errorf("%s: got %d segments", name, len(segs))
		}
	}
	if segmentTCP(good, 1) != nil || segmentTCP(good, 0) != nil {
		t.Error("a tiny segment size must be refused")
	}
}

func tcpHeaderOnly() []byte {
	f, l3, l4 := tcpFrame(false, false, 0, 0, 0x10)
	f[l3+l4+12] = 0xf0
	return f
}
