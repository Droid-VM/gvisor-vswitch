package ports

import (
	"encoding/binary"
	"math/bits"
)

const (
	etherIPv4 = 0x0800
	etherIPv6 = 0x86dd
	etherVLAN = 0x8100

	ipProtoTCP = 6

	tcpFin = 0x01
	tcpPsh = 0x08
	tcpCwr = 0x80

	// maxSegments bounds the work one frame can cause. A guest picks the
	// segment size itself.
	maxSegments = 512
)

// sum16 adds b to a ones' complement sum.
func sum16(sum uint64, b []byte) uint64 {
	for ; len(b) >= 4; b = b[4:] {
		sum += uint64(binary.BigEndian.Uint32(b))
	}
	if len(b) >= 2 {
		sum += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint64(b[0]) << 8
	}
	return sum
}

func foldChecksum(sum uint64) uint16 {
	lo, carry := bits.Add32(uint32(sum), uint32(sum>>32), 0)
	lo, carry = bits.Add32(lo, 0, carry)
	lo += carry
	for lo > 0xffff {
		lo = lo>>16 + lo&0xffff
	}
	return ^uint16(lo)
}

// segmentTCP does the work a NIC does for a TCP segmentation offload frame:
// it cuts the frame into frames of at most mss payload bytes each, with every
// header field and checksum filled in. It returns nil for a frame that is not
// plain TCP over IPv4 or IPv6, or not well formed.
func segmentTCP(frame []byte, mss int) [][]byte {
	if len(frame) < 14 || mss <= 0 {
		return nil
	}
	l3 := 14
	ether := binary.BigEndian.Uint16(frame[12:])
	for ether == etherVLAN {
		if len(frame) < l3+4 {
			return nil
		}
		ether = binary.BigEndian.Uint16(frame[l3+2:])
		l3 += 4
	}
	ip := frame[l3:]
	var l4, total int
	switch ether {
	case etherIPv4:
		if len(ip) < 20 || ip[0]>>4 != 4 || ip[9] != ipProtoTCP || binary.BigEndian.Uint16(ip[6:])&0x3fff != 0 {
			return nil
		}
		l4 = int(ip[0]&0xf) * 4
		total = int(binary.BigEndian.Uint16(ip[2:]))
		if l4 < 20 {
			return nil
		}
	case etherIPv6:
		if len(ip) < 40 || ip[0]>>4 != 6 || ip[6] != ipProtoTCP {
			return nil
		}
		l4 = 40
		total = 40 + int(binary.BigEndian.Uint16(ip[4:]))
	default:
		return nil
	}
	if total > len(ip) || total < l4+20 {
		return nil
	}
	ip = ip[:total]
	doff := int(ip[l4+12]>>4) * 4
	if doff < 20 || l4+doff > total {
		return nil
	}
	headers := l3 + l4 + doff
	payload := ip[l4+doff:]
	count := (len(payload) + mss - 1) / mss
	if count == 0 {
		count = 1
	}
	if count > maxSegments {
		return nil
	}
	seq := binary.BigEndian.Uint32(ip[l4+4:])
	flags := ip[l4+13]
	out := make([][]byte, 0, count)
	for i := range count {
		data := payload[i*mss : min((i+1)*mss, len(payload))]
		seg := make([]byte, headers+len(data))
		copy(seg, frame[:headers])
		copy(seg[headers:], data)
		h := seg[l3:]
		tcp := h[l4:]
		var pseudo uint64
		if ether == etherIPv4 {
			binary.BigEndian.PutUint16(h[2:], uint16(len(h)))
			binary.BigEndian.PutUint16(h[4:], binary.BigEndian.Uint16(ip[4:])+uint16(i))
			h[10], h[11] = 0, 0
			binary.BigEndian.PutUint16(h[10:], foldChecksum(sum16(0, h[:l4])))
			pseudo = sum16(0, h[12:20])
		} else {
			binary.BigEndian.PutUint16(h[4:], uint16(len(tcp)))
			pseudo = sum16(0, h[8:40])
		}
		binary.BigEndian.PutUint32(tcp[4:], seq+uint32(i*mss))
		tcp[13] = flags
		if i > 0 {
			tcp[13] &^= tcpCwr
		}
		if i < count-1 {
			tcp[13] &^= tcpFin | tcpPsh
		}
		tcp[16], tcp[17] = 0, 0
		binary.BigEndian.PutUint16(tcp[16:], foldChecksum(sum16(pseudo+ipProtoTCP+uint64(len(tcp)), tcp)))
		out = append(out, seg)
	}
	return out
}
