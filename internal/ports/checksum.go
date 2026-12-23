package ports

import (
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// completeChecksum finishes a TCP or UDP checksum that the sender left to its
// network card. Such a frame has only the sum of the pseudo header in the
// field, and the kernel's note about it is lost on the way through AF_XDP: a
// receiver behind another port would drop the frame. Frames with a complete
// checksum are left alone; a wrong one stays wrong.
func completeChecksum(frame []byte) {
	if len(frame) < header.EthernetMinimumSize {
		return
	}
	etherType := binary.BigEndian.Uint16(frame[12:])
	packet := frame[header.EthernetMinimumSize:]
	for etherType == etherVLAN {
		if len(packet) < 4 {
			return
		}
		etherType = binary.BigEndian.Uint16(packet[2:])
		packet = packet[4:]
	}

	var protocol tcpip.TransportProtocolNumber
	var source, target tcpip.Address
	var segment []byte
	switch etherType {
	case etherIPv4:
		ip := header.IPv4(packet)
		if !ip.IsValid(len(packet)) || ip.More() || ip.FragmentOffset() != 0 {
			return
		}
		protocol, source, target = ip.TransportProtocol(), ip.SourceAddress(), ip.DestinationAddress()
		segment = packet[ip.HeaderLength():ip.TotalLength()]
	case etherIPv6:
		ip := header.IPv6(packet)
		if !ip.IsValid(len(packet)) {
			return
		}
		protocol, source, target = ip.TransportProtocol(), ip.SourceAddress(), ip.DestinationAddress()
		segment = packet[header.IPv6MinimumSize:][:ip.PayloadLength()]
	default:
		return
	}

	var field int
	switch protocol {
	case header.TCPProtocolNumber:
		if len(segment) < header.TCPMinimumSize {
			return
		}
		field = header.TCPChecksumOffset
	case header.UDPProtocolNumber:
		if len(segment) < header.UDPMinimumSize {
			return
		}
		field = 6
	default:
		return
	}
	pseudo := header.PseudoHeaderChecksum(protocol, source, target, uint16(len(segment)))
	if binary.BigEndian.Uint16(segment[field:]) != pseudo {
		return
	}
	// The pseudo header is already in the field and so in the sum.
	sum := ^checksum.Checksum(segment, 0)
	if sum == 0 && protocol == header.UDPProtocolNumber {
		sum = 0xffff // zero means "no checksum" there
	}
	binary.BigEndian.PutUint16(segment[field:], sum)
}
