package gateway

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestEncodePP2(t *testing.T) {
	src := netip.MustParseAddrPort("10.0.100.50:40000")
	dst := netip.MustParseAddrPort("169.254.169.254:80")
	mac := []byte{0x02, 0x78, 0x99, 0xe8, 0x99, 0x84}
	got, err := EncodePP2(src, dst, [][2][]byte{{{PP2TypeGuestMAC}, mac}, {{PP2TypeGuestPort}, []byte("tap0")}})
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte{}, pp2Signature...)
	want = append(want, 0x21, 0x11, 0x00, 12+3+6+3+4)
	want = append(want, 10, 0, 100, 50, 169, 254, 169, 254, 0x9c, 0x40, 0x00, 0x50)
	want = append(want, 0xE0, 0x00, 0x06)
	want = append(want, mac...)
	want = append(want, 0xE1, 0x00, 0x04, 't', 'a', 'p', '0')
	if !bytes.Equal(got, want) {
		t.Fatalf("header\n got %x\nwant %x", got, want)
	}
	if _, err := EncodePP2(netip.MustParseAddrPort("[fd00::1]:1"), dst, nil); err == nil {
		t.Fatal("IPv6 must be refused")
	}
}
