package manager

import (
	"fmt"

	"github.com/HuJK/gvisor-vswitch/internal/api"
)

// mirrorQueue is how many frames a mirror holds for a reader that is busy.
const mirrorQueue = 4096

// OpenMirror copies the frames of one port, or of the whole switch when port
// is empty.
func (m *Manager) OpenMirror(port string) (api.Mirror, error) {
	if port != "" {
		m.mu.Lock()
		_, ok := m.ports[port]
		m.mu.Unlock()
		if !ok {
			return nil, fmt.Errorf("port %q not found", port)
		}
	}
	return m.sw.OpenMirror(port, mirrorQueue), nil
}
