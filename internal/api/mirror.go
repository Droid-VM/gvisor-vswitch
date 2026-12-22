package api

import (
	"bufio"
	"encoding/binary"
	"net/http"

	"github.com/HuJK/gvisor-vswitch/internal/switchcore"
)

// Mirror is a running copy of switched frames (switchcore.Mirror).
type Mirror interface {
	Frames() <-chan switchcore.MirrorFrame
	Dropped() uint64
	Close()
}

// MirrorRecordLen is the length of the header in front of each frame of
// GET /api/v1/mirror, little endian: the frame's length (4 bytes), how many
// frames were dropped so far because the reader was slow (4 bytes, wrapping),
// and the time in nanoseconds since 1970 (8 bytes).
const MirrorRecordLen = 16

// mirror streams copies of the switched frames until the reader leaves. An
// empty record comes first, so the reader knows from when it sees everything.
func (h *handlers) mirror(w http.ResponseWriter, r *http.Request) {
	m, err := h.b.OpenMirror(r.URL.Query().Get("port"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	defer m.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	flusher, _ := w.(http.Flusher)
	out := bufio.NewWriterSize(w, 256<<10)
	var header [MirrorRecordLen]byte
	if _, err := out.Write(header[:]); err != nil {
		return
	}
	for {
		var frame switchcore.MirrorFrame
		select {
		case frame = <-m.Frames():
		default:
			// Nothing waits: what was written goes out before this sleeps.
			if out.Flush() != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case frame = <-m.Frames():
			case <-r.Context().Done():
				return
			}
		}
		binary.LittleEndian.PutUint32(header[0:], uint32(len(frame.Data)))
		binary.LittleEndian.PutUint32(header[4:], uint32(m.Dropped()))
		binary.LittleEndian.PutUint64(header[8:], uint64(frame.Time.UnixNano()))
		if _, err := out.Write(header[:]); err != nil {
			return
		}
		if _, err := out.Write(frame.Data); err != nil {
			return
		}
	}
}
