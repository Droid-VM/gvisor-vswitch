package switchcore

import (
	"testing"
	"time"
)

func TestPortQoS_LossAndDelayAndRateLimit(t *testing.T) {
	sw := New()
	defer sw.Close()

	p1 := &fakePort{id: "p1"}
	p2 := &fakePort{id: "p2"}
	if err := sw.AddPort(p1, PortAttrs{VLAN: VLANTrunk}); err != nil {
		t.Fatal(err)
	}
	if err := sw.AddPort(p2, PortAttrs{
		VLAN:        VLANTrunk,
		LossPercent: 100,
	}); err != nil {
		t.Fatal(err)
	}

	pkt := make([]byte, 64)
	copy(pkt[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
	copy(pkt[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	sw.Deliver("p1", pkt)
	if got := p2.take(); len(got) != 0 {
		t.Fatalf("expected 100%% loss to drop frame, got %d frames", len(got))
	}

	// Test delay delivery
	if err := sw.UpdatePortAttrs("p2", PortAttrs{
		VLAN:    VLANTrunk,
		DelayMs: 40,
	}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	sw.Deliver("p1", pkt)
	if got := p2.take(); len(got) != 0 {
		t.Fatalf("expected delayed frame not to arrive immediately")
	}
	time.Sleep(80 * time.Millisecond)
	if got := p2.take(); len(got) != 1 {
		t.Fatalf("expected delayed frame after 80ms, got %d (elapsed %v)", len(got), time.Since(start))
	}

	// Test rate limit drops excess bursts
	if err := sw.UpdatePortAttrs("p2", PortAttrs{
		VLAN:       VLANTrunk,
		TxRateKbps: 64, // 8 KB/s, burst 16 KB
	}); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 1500)
	copy(big[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
	copy(big[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	for i := 0; i < 40; i++ {
		sw.Deliver("p1", big)
	}
	delivered := len(p2.take())
	if delivered >= 40 {
		t.Fatalf("expected token bucket to drop excess frames, delivered all %d", delivered)
	}
}
