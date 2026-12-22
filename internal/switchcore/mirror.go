package switchcore

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// MirrorFrame is a copy of one switched frame.
type MirrorFrame struct {
	Time time.Time
	Data []byte
}

// Mirror receives copies of the frames the switch forwards. A reader that
// falls behind loses frames, which Dropped counts; it never slows the
// switch.
type Mirror struct {
	sw      *Switch
	port    string
	frames  chan MirrorFrame
	dropped atomic.Uint64
	once    sync.Once
}

// OpenMirror starts mirroring. With an empty port it takes every frame once,
// as it is accepted from its source, a VLAN's frames with their tag. With a
// port it takes what that port sends and receives, as the port sees it.
func (s *Switch) OpenMirror(port string, queue int) *Mirror {
	m := &Mirror{sw: s, port: port, frames: make(chan MirrorFrame, queue)}
	s.editMirrors(func(list []*Mirror) []*Mirror { return append(list, m) })
	return m
}

// Frames is where the copies arrive. It is never closed.
func (m *Mirror) Frames() <-chan MirrorFrame { return m.frames }

// Dropped is how many frames found the queue full.
func (m *Mirror) Dropped() uint64 { return m.dropped.Load() }

func (m *Mirror) Close() {
	m.once.Do(func() {
		m.sw.editMirrors(func(list []*Mirror) []*Mirror {
			return slices.DeleteFunc(list, func(o *Mirror) bool { return o == m })
		})
	})
}

// editMirrors replaces the list; the forwarding path reads it without a lock,
// and finds nil there while nothing is mirrored.
func (s *Switch) editMirrors(edit func([]*Mirror) []*Mirror) {
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	var list []*Mirror
	if old := s.mirrors.Load(); old != nil {
		list = slices.Clone(*old)
	}
	if list = edit(list); len(list) == 0 {
		s.mirrors.Store(nil)
		return
	}
	s.mirrors.Store(&list)
}

func (m *Mirror) offer(at time.Time, frame []byte) {
	select {
	case m.frames <- MirrorFrame{Time: at, Data: slices.Clone(frame)}:
	default:
		m.dropped.Add(1)
	}
}

func mirrorIngress(mirrors []*Mirror, src string, v *frameVariants) {
	now := time.Now()
	for _, m := range mirrors {
		switch {
		case m.port == src:
			m.offer(now, v.f.data)
		case m.port != "":
		case v.key == untaggedKey:
			m.offer(now, v.untaggedForm())
		default:
			m.offer(now, v.taggedForm())
		}
	}
}

func mirrorEgress(mirrors []*Mirror, dst string, frame []byte) {
	for _, m := range mirrors {
		if m.port == dst {
			m.offer(time.Now(), frame)
		}
	}
}
