package ports

import (
	"bytes"
	"encoding/binary"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

type segmentCase struct {
	name     string
	v6, vlan bool
	protocol tcpip.TransportProtocolNumber
}

// partialFrame builds a frame as a guest hands it to its network card, and
// returns the offset of the segment too.
func partialFrame(c segmentCase, payload []byte) ([]byte, int, uint16) {
	size, field := header.TCPMinimumSize, header.TCPChecksumOffset
	if c.protocol == header.UDPProtocolNumber {
		size, field = header.UDPMinimumSize, 6
	}
	segment := append(make([]byte, size), payload...)
	binary.BigEndian.PutUint16(segment[0:], 40000)
	binary.BigEndian.PutUint16(segment[2:], 9000)
	if c.protocol == header.UDPProtocolNumber {
		binary.BigEndian.PutUint16(segment[4:], uint16(len(segment)))
	} else {
		segment[header.TCPDataOffset] = 5 << 4
	}

	var ip []byte
	var source, target tcpip.Address
	etherType := uint16(etherIPv4)
	if c.v6 {
		etherType = etherIPv6
		source = tcpip.AddrFrom16([16]byte{0xfd, 15: 1})
		target = tcpip.AddrFrom16([16]byte{0xfd, 15: 2})
		ip = make([]byte, header.IPv6MinimumSize)
		header.IPv6(ip).Encode(&header.IPv6Fields{
			PayloadLength: uint16(len(segment)), TransportProtocol: c.protocol, HopLimit: 64,
			SrcAddr: source, DstAddr: target,
		})
	} else {
		source = tcpip.AddrFrom4([4]byte{192, 168, 50, 128})
		target = tcpip.AddrFrom4([4]byte{192, 168, 50, 129})
		ip = make([]byte, header.IPv4MinimumSize)
		header.IPv4(ip).Encode(&header.IPv4Fields{
			TotalLength: uint16(len(ip) + len(segment)), TTL: 64, Protocol: uint8(c.protocol),
			SrcAddr: source, DstAddr: target,
		})
	}
	pseudo := header.PseudoHeaderChecksum(c.protocol, source, target, uint16(len(segment)))
	binary.BigEndian.PutUint16(segment[field:], pseudo)

	frame := make([]byte, 12)
	if c.vlan {
		frame = append(frame, 0x81, 0, 0, 7)
	}
	frame = binary.BigEndian.AppendUint16(frame, etherType)
	frame = append(frame, ip...)
	at := len(frame)
	return append(frame, segment...), at, pseudo
}

func TestCompleteChecksum(t *testing.T) {
	for _, c := range []segmentCase{
		{"tcp4", false, false, header.TCPProtocolNumber},
		{"udp4", false, false, header.UDPProtocolNumber},
		{"tcp6", true, false, header.TCPProtocolNumber},
		{"udp6", true, false, header.UDPProtocolNumber},
		{"tagged", false, true, header.TCPProtocolNumber},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, payload := range []string{"", "x", "odd length payload", "an even payload!"} {
				frame, at, pseudo := partialFrame(c, []byte(payload))
				end := len(frame)
				frame = append(frame, 0xaa, 0xbb, 0xcc) // padding of a short frame is not summed
				completeChecksum(frame)
				if sum := checksum.Checksum(frame[at:end], pseudo); sum != 0xffff {
					t.Errorf("payload %q: the receiver's sum is %#x", payload, sum)
				}
				again := append([]byte(nil), frame...)
				if completeChecksum(again); !bytes.Equal(again, frame) {
					t.Errorf("payload %q: a complete checksum was changed", payload)
				}
			}
		})
	}
}

func TestCompleteChecksumLeavesOthersAlone(t *testing.T) {
	whole, at, _ := partialFrame(segmentCase{protocol: header.TCPProtocolNumber}, []byte("payload"))
	wrong := append([]byte(nil), whole...)
	wrong[at+header.TCPChecksumOffset] ^= 0x55
	fragment := append([]byte(nil), whole...)
	fragment[header.EthernetMinimumSize+6] |= 0x20 // more fragments
	for name, frame := range map[string][]byte{"wrong checksum": wrong, "fragment": fragment} {
		before := append([]byte(nil), frame...)
		if completeChecksum(frame); !bytes.Equal(before, frame) {
			t.Errorf("%s: the frame was changed", name)
		}
	}
	for size := 0; size < len(whole); size++ { // cut frames must not panic
		completeChecksum(append([]byte(nil), whole[:size]...))
	}
}
