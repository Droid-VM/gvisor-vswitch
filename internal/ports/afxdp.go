//go:build linux && (amd64 || arm64)

package ports

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/xdp"

	"github.com/HuJK/gvisor-vswitch/internal/switchcore"
)

// AF_XDP port: takes over a NIC by attaching an XDP program that redirects
// every ingress frame on the bound queue to an AF_XDP socket; egress frames
// are written to the socket's TX ring. The NIC is put into promiscuous mode
// so frames for any MAC reach the switch. Requires root (CAP_NET_ADMIN +
// CAP_BPF) and a kernel with AF_XDP (generic/copy mode works on any driver,
// including veth).

const (
	xdpActionDrop = 1 // XDP_DROP
	xdpActionPass = 2 // XDP_PASS: fallback for queues without a socket
	// rxQueueIndexOffset is offsetof(struct xdp_md, rx_queue_index).
	rxQueueIndexOffset = 16
	afxdpMaxQueues     = 64
	afxdpPollTimeout   = 500 // ms; bounds shutdown latency of the RX loop

	// afxdpMaxRx is the largest frame the kernel fits in a UMEM frame (4096)
	// behind its headroom. A VM hands over segmentation offload frames of up
	// to 64 KiB, which AF_XDP can only drop.
	afxdpMaxRx = 4096 - 256
	// afxdpMaxTx is the largest frame Send accepts.
	afxdpMaxTx = 3584
	// largeMark is XORed into the EtherType of a frame that takes the other
	// way in, so that the host's own network stack ignores it.
	largeMark = 0x5a5a
	// largeBatch bounds how many large frames one turn of the RX loop reads.
	largeBatch = 64
	// virtioNetHdrLen is the header PACKET_VNET_HDR puts before each frame.
	virtioNetHdrLen = 10
)

// AFXDPConfig describes an af_xdp port.
type AFXDPConfig struct {
	ID        string
	Interface string
	QueueID   int
}

type afxdpPort struct {
	id      string
	sw      *switchcore.Switch
	ref     *switchcore.PortRef
	iface   string
	ifindex int

	cb      *xdp.ControlBlock
	sockFD  int
	largeFD int // AF_PACKET socket for frames AF_XDP cannot take, or -1
	prog    *ebpf.Program
	xskMap  *ebpf.Map
	xdpLink link.Link

	nlLink     netlink.Link
	setPromisc bool // whether we enabled promisc (to restore on close)

	closed chan struct{}
	once   sync.Once
}

// buildRedirectObjects creates the XSK map and the XDP program:
//
//	if (data_end - data <= afxdpMaxRx)
//		return bpf_redirect_map(&xsks_map, ctx->rx_queue_index, XDP_PASS);
//	if (h_proto is not IPv4, IPv6 or VLAN)
//		return XDP_DROP;
//	h_proto ^= largeMark;
//	return XDP_PASS;
//
// A passed frame reaches the AF_PACKET socket with its offload information.
// No protocol handler knows its EtherType, so the host never routes it.
func buildRedirectObjects() (*ebpf.Map, *ebpf.Program, error) {
	xskMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "gvsw_xsks",
		Type:       ebpf.XSKMap,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: afxdpMaxQueues,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("create XSK map: %w", err)
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "gvsw_redirect",
		Type: ebpf.XDP,
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 0, asm.Word), // data
			asm.LoadMem(asm.R3, asm.R1, 4, asm.Word), // data_end
			asm.Mov.Reg(asm.R4, asm.R3),
			asm.Sub.Reg(asm.R4, asm.R2),
			asm.JLE.Imm(asm.R4, afxdpMaxRx, "redirect"),
			asm.Mov.Imm(asm.R0, xdpActionDrop),
			asm.Mov.Reg(asm.R4, asm.R2),
			asm.Add.Imm(asm.R4, 14),
			asm.JGT.Reg(asm.R4, asm.R3, "exit"),
			asm.LoadMem(asm.R5, asm.R2, 12, asm.Half),
			asm.JEq.Imm(asm.R5, int32(ntohs(etherIPv4)), "pass"),
			asm.JEq.Imm(asm.R5, int32(ntohs(etherIPv6)), "pass"),
			asm.JNE.Imm(asm.R5, int32(ntohs(etherVLAN)), "exit"),
			asm.Xor.Imm(asm.R5, largeMark).WithSymbol("pass"), // reads the same in both byte orders
			asm.StoreMem(asm.R2, 12, asm.R5, asm.Half),
			asm.Mov.Imm(asm.R0, xdpActionPass),
			asm.Return().WithSymbol("exit"),
			asm.LoadMem(asm.R2, asm.R1, rxQueueIndexOffset, asm.Word).WithSymbol("redirect"),
			asm.LoadMapPtr(asm.R1, xskMap.FD()),
			asm.Mov.Imm(asm.R3, xdpActionPass),
			asm.FnRedirectMap.Call(),
			asm.Return(),
		},
		License: "Apache-2.0",
	})
	if err != nil {
		xskMap.Close()
		return nil, nil, fmt.Errorf("load XDP program: %w", err)
	}
	return xskMap, prog, nil
}

// ntohs converts between network and host byte order.
func ntohs(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

// openLargeSocket opens the AF_PACKET socket that takes the frames the XDP
// program passes on.
func openLargeSocket(ifindex int) (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	err = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VNET_HDR, 1)
	if err == nil {
		err = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1)
	}
	if err == nil {
		// Best effort: room for a full TCP window of 64 KiB frames.
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20)
		// Binding last: nothing is queued before the options are set.
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: ntohs(unix.ETH_P_ALL), Ifindex: ifindex})
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// unmarkLarge undoes what the XDP program did to a passed frame. It reports
// false for any other frame.
func unmarkLarge(frame []byte) bool {
	if len(frame) <= afxdpMaxRx {
		return false
	}
	ether := binary.BigEndian.Uint16(frame[12:]) ^ largeMark
	if ether != etherIPv4 && ether != etherIPv6 && ether != etherVLAN {
		return false
	}
	binary.BigEndian.PutUint16(frame[12:], ether)
	return true
}

// readLarge switches the frames waiting on the AF_PACKET socket.
func (p *afxdpPort) readLarge(buf []byte) {
	for range largeBatch {
		n, err := unix.Read(p.largeFD, buf)
		if err != nil || n < virtioNetHdrLen {
			return
		}
		// struct virtio_net_hdr: flags, gso_type, hdr_len, gso_size, ...
		mss := int(binary.NativeEndian.Uint16(buf[4:]))
		frame := buf[virtioNetHdrLen:n]
		if !unmarkLarge(frame) {
			continue
		}
		for _, segment := range segmentTCP(frame, mss) {
			p.ref.Deliver(segment)
		}
	}
}

// NewAFXDP attaches to cfg.Interface and returns the port.
func NewAFXDP(sw *switchcore.Switch, cfg AFXDPConfig) (ManagedPort, error) {
	if cfg.Interface == "" {
		return nil, fmt.Errorf("af_xdp transport requires interface")
	}
	if cfg.QueueID < 0 || cfg.QueueID >= afxdpMaxQueues {
		return nil, fmt.Errorf("af_xdp queue_id must be 0-%d", afxdpMaxQueues-1)
	}

	nlLink, err := netlink.LinkByName(cfg.Interface)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", cfg.Interface, err)
	}
	if err := netlink.LinkSetUp(nlLink); err != nil {
		return nil, fmt.Errorf("set %s up: %w", cfg.Interface, err)
	}

	p := &afxdpPort{
		id:      cfg.ID,
		sw:      sw,
		ref:     sw.Ref(cfg.ID),
		iface:   cfg.Interface,
		ifindex: nlLink.Attrs().Index,
		nlLink:  nlLink,
		largeFD: -1,
		closed:  make(chan struct{}),
	}
	fail := func(err error) (ManagedPort, error) {
		p.teardown()
		return nil, err
	}

	// The switch forwards frames for arbitrary MACs through this port.
	if nlLink.Attrs().Promisc == 0 {
		if err := netlink.SetPromiscOn(nlLink); err != nil {
			return fail(fmt.Errorf("set %s promisc: %w", cfg.Interface, err))
		}
		p.setPromisc = true
	}

	if p.largeFD, err = openLargeSocket(p.ifindex); err != nil {
		return fail(fmt.Errorf("AF_PACKET socket on %s: %w", cfg.Interface, err))
	}

	if p.xskMap, p.prog, err = buildRedirectObjects(); err != nil {
		return fail(err)
	}

	ifindex := nlLink.Attrs().Index
	p.xdpLink, err = link.AttachXDP(link.XDPOptions{Program: p.prog, Interface: ifindex})
	if err != nil {
		// Driver-native mode unsupported: fall back to generic (skb).
		p.xdpLink, err = link.AttachXDP(link.XDPOptions{
			Program:   p.prog,
			Interface: ifindex,
			Flags:     link.XDPGenericMode,
		})
		if err != nil {
			return fail(fmt.Errorf("attach XDP to %s: %w", cfg.Interface, err))
		}
	}

	opts := xdp.DefaultOpts()
	opts.Bind = true
	opts.UseNeedWakeup = true
	p.cb, err = xdp.New(uint32(ifindex), uint32(cfg.QueueID), opts)
	if err != nil {
		return fail(fmt.Errorf("AF_XDP socket on %s queue %d: %w", cfg.Interface, cfg.QueueID, err))
	}
	p.sockFD = int(p.cb.UMEM.SockFD())

	key := uint32(cfg.QueueID)
	val := p.cb.UMEM.SockFD()
	if err := p.xskMap.Update(&key, &val, 0); err != nil {
		return fail(fmt.Errorf("register socket in XSK map: %w", err))
	}

	p.cb.UMEM.Lock()
	p.cb.Fill.FillAll(&p.cb.UMEM)
	p.cb.UMEM.Unlock()

	// Prefer event-driven link-removal detection (netlink RTM_DELLINK);
	// fall back to periodic existence checks in the RX loop only when the
	// subscription cannot be established.
	pollFallback := !p.watchLink()

	go p.rxLoop(p.sockFD, pollFallback)
	return p, nil
}

// watchLink subscribes to netlink link updates and takes the port offline
// the moment the interface is deleted (hotplug removal, qemu shutdown).
// Returns false if the subscription could not be set up.
func (p *afxdpPort) watchLink() bool {
	ch := make(chan netlink.LinkUpdate, 16)
	if err := netlink.LinkSubscribe(ch, p.closed); err != nil {
		return false
	}
	go func() {
		for {
			select {
			case <-p.closed:
				return
			case u, ok := <-ch:
				if !ok {
					return
				}
				if u.Header.Type == unix.RTM_DELLINK && u.Link.Attrs().Index == p.ifindex {
					p.linkGone()
					return
				}
			}
		}
	}()
	return true
}

// linkGone takes the port offline after its interface vanished.
func (p *afxdpPort) linkGone() {
	select {
	case <-p.closed:
		return
	default:
	}
	p.Close()
	p.sw.NotifyDown(p.id)
}

func (p *afxdpPort) rxLoop(sockFD int, pollFallback bool) {
	// With pollFallback the interface-existence check runs roughly every
	// 2 seconds (no netlink subscription); otherwise the netlink watcher
	// handles removal and only POLLERR triggers a verification here.
	idleTicks := 0
	large := make([]byte, virtioNetHdrLen+1<<16+64)
	for {
		pfds := []unix.PollFd{{Fd: int32(sockFD), Events: unix.POLLIN}, {Fd: int32(p.largeFD), Events: unix.POLLIN}}
		n, err := unix.Poll(pfds, afxdpPollTimeout)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return // socket closed
		}
		select {
		case <-p.closed:
			return
		default:
		}

		if n > 0 && pfds[0].Revents&(unix.POLLERR|unix.POLLHUP) != 0 {
			if !p.linkExists() {
				p.linkGone()
				return
			}
			// Persistent POLLERR with a live link: back off instead
			// of spinning.
			time.Sleep(100 * time.Millisecond)
		} else if pollFallback && n == 0 {
			if idleTicks++; idleTicks >= 4 {
				idleTicks = 0
				if !p.linkExists() {
					p.linkGone()
					return
				}
			}
		}
		if n == 0 {
			continue
		}
		if pfds[1].Revents != 0 {
			p.readLarge(large)
		}

		nReceived, rxIndex := p.cb.RX.Peek()
		if nReceived == 0 {
			continue
		}
		frames := make([][]byte, 0, nReceived)
		p.cb.UMEM.Lock()
		for i := uint32(0); i < nReceived; i++ {
			desc := p.cb.RX.Get(rxIndex + i)
			data := p.cb.UMEM.Get(desc)
			frames = append(frames, append([]byte(nil), data...))
			p.cb.UMEM.FreeFrame(desc.Addr)
		}
		p.cb.Fill.FillAll(&p.cb.UMEM)
		p.cb.UMEM.Unlock()
		p.cb.RX.Release(nReceived)

		for _, f := range frames {
			completeChecksum(f)
			p.ref.Deliver(f)
		}
	}
}

func (p *afxdpPort) linkExists() bool {
	_, err := netlink.LinkByIndex(p.ifindex)
	return err == nil
}

func (p *afxdpPort) ID() string { return p.id }

func (p *afxdpPort) Send(_ switchcore.Meta, frame []byte) bool {
	select {
	case <-p.closed:
		return false
	default:
	}
	// Frames must fit a UMEM frame (4096) minus the kernel's headroom.
	if len(frame) > afxdpMaxTx {
		return false
	}
	p.cb.UMEM.Lock()
	p.cb.Completion.FreeAll(&p.cb.UMEM)
	nReserved, index := p.cb.TX.Reserve(&p.cb.UMEM, 1)
	if nReserved == 0 {
		p.cb.UMEM.Unlock()
		return false
	}
	desc := unix.XDPDesc{
		Addr: p.cb.UMEM.AllocFrame(),
		Len:  uint32(len(frame)),
	}
	copy(p.cb.UMEM.Get(desc), frame)
	p.cb.TX.Set(index, desc)
	p.cb.UMEM.Unlock()
	p.cb.TX.Notify()
	return true
}

func (p *afxdpPort) Close() error {
	p.once.Do(func() {
		close(p.closed)
		p.teardown()
	})
	return nil
}

// teardown releases kernel resources. It runs at most once: either from the
// constructor's failure path (before the RX goroutine exists) or from Close.
func (p *afxdpPort) teardown() {
	if p.sockFD > 0 {
		unix.Close(p.sockFD)
	}
	if p.largeFD >= 0 {
		unix.Close(p.largeFD)
	}
	if p.xdpLink != nil {
		p.xdpLink.Close()
	}
	if p.prog != nil {
		p.prog.Close()
	}
	if p.xskMap != nil {
		p.xskMap.Close()
	}
	if p.setPromisc {
		netlink.SetPromiscOff(p.nlLink)
	}
}

func (p *afxdpPort) Status() Status {
	select {
	case <-p.closed:
		return Status{Online: false, Peer: p.iface}
	default:
		return Status{Online: true, Peer: p.iface}
	}
}
