package switchcore

import (
	"bytes"
	"testing"
	"time"
)

func mirrored(m *Mirror) [][]byte {
	var out [][]byte
	for {
		select {
		case f := <-m.Frames():
			out = append(out, f.Data)
		default:
			return out
		}
	}
}

func TestMirrorSwitchAndPort(t *testing.T) {
	sw, _ := newTestSwitch(t, map[string]PortAttrs{
		"a": {VLAN: 10}, "b": {VLAN: 10}, "c": {VLAN: 20}, "trunk": {VLAN: VLANTrunk},
	})
	a, b := mac("02:00:00:00:00:0a"), mac("02:00:00:00:00:0b")
	all, onlyB, onlyC := sw.OpenMirror("", 16), sw.OpenMirror("b", 16), sw.OpenMirror("c", 16)

	first := frame(b, a, -1, 1)
	sw.Deliver("a", bytes.Clone(first)) // flooded to b and trunk, one record
	sw.Deliver("b", frame(a, b, -1, 2))

	tagged := append(append(bytes.Clone(first[:12]), 0x81, 0, 0, 10), first[12:]...)
	if got := mirrored(all); len(got) != 2 || !bytes.Equal(got[0], tagged) {
		t.Fatalf("switch mirror: %x", got)
	}
	if got := mirrored(onlyB); len(got) != 2 || !bytes.Equal(got[0], first) {
		t.Fatalf("port mirror: %x", got)
	}
	if got := mirrored(onlyC); len(got) != 0 {
		t.Fatalf("another VLAN's port saw %x", got)
	}

	all.Close()
	all.Close()
	onlyB.Close()
	onlyC.Close()
	if sw.mirrors.Load() != nil {
		t.Fatal("closed mirrors remain")
	}
	sw.Deliver("a", bytes.Clone(first))
	if got := mirrored(all); len(got) != 0 {
		t.Fatalf("closed mirror saw %x", got)
	}
}

func TestMirrorSeesDelayedFrames(t *testing.T) {
	sw, _ := newTestSwitch(t, map[string]PortAttrs{"a": {}, "b": {DelayMs: 1}})
	m := sw.OpenMirror("b", 4)
	defer m.Close()
	sent := frame(mac("02:00:00:00:00:0b"), mac("02:00:00:00:00:0a"), -1, 1)
	sw.Deliver("a", bytes.Clone(sent))
	select {
	case got := <-m.Frames():
		if !bytes.Equal(got.Data, sent) {
			t.Fatalf("port mirror: %x", got.Data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a delayed frame was not mirrored")
	}
}

func TestMirrorDropsWhenFull(t *testing.T) {
	sw, ports := newTestSwitch(t, map[string]PortAttrs{"a": {}, "b": {}})
	m := sw.OpenMirror("", 2)
	defer m.Close()
	for i := byte(0); i < 5; i++ {
		sw.Deliver("a", frame(mac("02:00:00:00:00:0b"), mac("02:00:00:00:00:0a"), -1, i))
	}
	if len(mirrored(m)) != 2 || m.Dropped() != 3 {
		t.Fatalf("dropped %d", m.Dropped())
	}
	if got := ports["b"].take(); len(got) != 5 {
		t.Fatalf("a full mirror cost the switch frames: %d arrived", len(got))
	}
}
