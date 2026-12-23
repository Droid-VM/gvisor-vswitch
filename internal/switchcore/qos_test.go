package switchcore

import (
	"testing"
	"testing/synctest"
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
		t.Fatalf("expected the limit to hold back excess frames, delivered all %d", delivered)
	}
}

// qosFrame is a unicast frame of size bytes from station 1 to station 2, numbered in its payload.
func qosFrame(size, number int) []byte {
	f := make([]byte, size)
	copy(f, []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0})
	f[14], f[15] = byte(number>>8), byte(number)
	return f
}

func qosSwitch(t *testing.T, from, to PortAttrs) (*Switch, *fakePort) {
	sw := New()
	from.VLAN, to.VLAN = VLANTrunk, VLANTrunk
	out := &fakePort{id: "p2"}
	if err := sw.AddPort(&fakePort{id: "p1"}, from); err != nil {
		t.Fatal(err)
	}
	if err := sw.AddPort(out, to); err != nil {
		t.Fatal(err)
	}
	return sw, out
}

// A sender that keeps a bounded window in flight, as TCP does, must get the
// rate that was set in either direction, without loss and in order.
func TestPortQoS_WindowedSenderGetsTheRate(t *testing.T) {
	for name, attrs := range map[string][2]PortAttrs{
		"to the port":              {{}, {TxRateKbps: 8000}},
		"from the port":            {{RxRateKbps: 8000}, {}},
		"to the port, with jitter": {{}, {TxRateKbps: 8000, DelayMs: 20, JitterMs: 10}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sw, out := qosSwitch(t, attrs[0], attrs[1])
				defer sw.Close()
				sent, got := 0, 0
				for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(time.Millisecond) {
					for ; sent-got < 64; sent++ {
						sw.Deliver("p1", qosFrame(1500, sent))
					}
					for _, f := range out.take() {
						if n := int(f[14])<<8 | int(f[15]); n != got {
							t.Fatalf("frame %d arrived where %d was due", n, got)
						}
						got++
					}
				}
				if rate := got * 1500 * 8 / 10 / 1000; rate < 7600 || rate > 8200 {
					t.Fatalf("got %d kbit/s, want about 8000", rate)
				}
				sw.RemovePort("p1")
				sw.RemovePort("p2")
			})
		})
	}
}

func TestPortQoS_QueueIsBoundedAndClearedWithTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sw, out := qosSwitch(t, PortAttrs{}, PortAttrs{TxRateKbps: 1000})
		defer sw.Close()
		for i := range 1000 {
			sw.Deliver("p1", qosFrame(1500, i))
		}
		if stats, _ := sw.PortStats("p2"); stats.TxDropped < 850 {
			t.Fatalf("only %d of 1000 frames dropped: the queue is not bounded", stats.TxDropped)
		}
		if err := sw.UpdatePortAttrs("p2", PortAttrs{VLAN: VLANTrunk}); err != nil {
			t.Fatal(err)
		}
		out.take()
		sw.Deliver("p1", qosFrame(1500, 0))
		synctest.Wait()
		if n := len(out.take()); n != 1 {
			t.Fatalf("%d frames right after the limit was lifted, want 1", n)
		}
		time.Sleep(5 * time.Second)
		if n := len(out.take()); n != 0 {
			t.Fatalf("%d stale frames arrived later", n)
		}
	})
}
