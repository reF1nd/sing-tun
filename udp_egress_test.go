package tun

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/x/list"
)

type stubInterfaceFinder struct {
	access     sync.Mutex
	interfaces []control.Interface
	callbacks  list.List[control.InterfaceUpdateCallback]
}

func (f *stubInterfaceFinder) Update() error { return nil }

func (f *stubInterfaceFinder) setInterfaces(interfaces []control.Interface) {
	f.access.Lock()
	f.interfaces = append([]control.Interface(nil), interfaces...)
	var cbs []control.InterfaceUpdateCallback
	for e := f.callbacks.Front(); e != nil; e = e.Next() {
		cbs = append(cbs, e.Value)
	}
	f.access.Unlock()
	for _, cb := range cbs {
		cb(interfaces)
	}
}

func (f *stubInterfaceFinder) Interfaces() []control.Interface {
	f.access.Lock()
	defer f.access.Unlock()
	return append([]control.Interface(nil), f.interfaces...)
}

func (f *stubInterfaceFinder) ByName(name string) (*control.Interface, error) {
	f.access.Lock()
	defer f.access.Unlock()
	for i := range f.interfaces {
		if f.interfaces[i].Name == name {
			iif := f.interfaces[i]
			return &iif, nil
		}
	}
	return nil, errors.New("not found")
}

func (f *stubInterfaceFinder) ByIndex(index int) (*control.Interface, error) {
	f.access.Lock()
	defer f.access.Unlock()
	for i := range f.interfaces {
		if f.interfaces[i].Index == index {
			iif := f.interfaces[i]
			return &iif, nil
		}
	}
	return nil, errors.New("not found")
}

func (f *stubInterfaceFinder) ByAddr(addr netip.Addr) (*control.Interface, error) {
	f.access.Lock()
	defer f.access.Unlock()
	for i := range f.interfaces {
		for _, p := range f.interfaces[i].Addresses {
			if p.Addr() == addr {
				iif := f.interfaces[i]
				return &iif, nil
			}
		}
	}
	return nil, errors.New("not found")
}

func (f *stubInterfaceFinder) RegisterInterfaceUpdateCallback(cb control.InterfaceUpdateCallback) *list.Element[control.InterfaceUpdateCallback] {
	f.access.Lock()
	defer f.access.Unlock()
	return f.callbacks.PushBack(cb)
}

func (f *stubInterfaceFinder) UnregisterInterfaceUpdateCallback(el *list.Element[control.InterfaceUpdateCallback]) {
	f.access.Lock()
	defer f.access.Unlock()
	f.callbacks.Remove(el)
}

type stubDefaultInterfaceMonitor struct {
	defaultIf *control.Interface
	myIfs     []string
}

func (m *stubDefaultInterfaceMonitor) Start() error                         { return nil }
func (m *stubDefaultInterfaceMonitor) Close() error                         { return nil }
func (m *stubDefaultInterfaceMonitor) DefaultInterface() *control.Interface { return m.defaultIf }
func (m *stubDefaultInterfaceMonitor) OverrideAndroidVPN() bool             { return false }
func (m *stubDefaultInterfaceMonitor) AndroidVPNEnabled() bool              { return false }
func (m *stubDefaultInterfaceMonitor) RegisterMyInterface(name string) {
	m.myIfs = append(m.myIfs, name)
}
func (m *stubDefaultInterfaceMonitor) MyInterfaces() []string { return m.myIfs }
func (m *stubDefaultInterfaceMonitor) RegisterCallback(DefaultInterfaceUpdateCallback) *list.Element[DefaultInterfaceUpdateCallback] {
	return nil
}
func (m *stubDefaultInterfaceMonitor) UnregisterCallback(*list.Element[DefaultInterfaceUpdateCallback]) {
}

func TestWatchUDPEgressNilMonitorAndFinder(t *testing.T) {
	stop := WatchUDPEgress(UDPEgressOptions{Logger: logger.NOP(), Network: "udp4"}, func(int, netip.Prefix, control.Func) (func(), error) {
		t.Fatal("add should not be called with nil InterfaceFinder")
		return nil, nil
	})
	stop()

	prefix := netip.MustParsePrefix("198.51.100.10/24")
	finder := &stubInterfaceFinder{
		interfaces: []control.Interface{{
			Index:     7,
			Name:      "eth7",
			Flags:     net.FlagUp | net.FlagBroadcast,
			Addresses: []netip.Prefix{prefix},
		}},
	}
	var gotIndex int
	var gotPrefix netip.Prefix
	var removed atomic.Int32
	stop = WatchUDPEgress(UDPEgressOptions{
		Logger:          logger.NOP(),
		Network:         "udp4",
		InterfaceFinder: finder,
	}, func(ifIndex int, p netip.Prefix, _ control.Func) (func(), error) {
		gotIndex = ifIndex
		gotPrefix = p
		return func() { removed.Add(1) }, nil
	})
	if gotIndex != 7 || gotPrefix != prefix {
		t.Fatalf("nil-monitor WatchUDPEgress got (%d, %v), want (7, %v)", gotIndex, gotPrefix, prefix)
	}
	stop()
	stop()
	if removed.Load() != 1 {
		t.Fatalf("removed = %d, want 1", removed.Load())
	}
}

func TestWatchUDPEgressMyInterfacesIndexAndExemptToggle(t *testing.T) {
	defaultIf := control.Interface{
		Index:     1,
		Name:      "eth0",
		Flags:     net.FlagUp | net.FlagBroadcast,
		Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")},
	}
	myTun := control.Interface{
		Index:     2,
		Name:      "tun0",
		Flags:     net.FlagUp | net.FlagBroadcast,
		Addresses: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")},
	}
	lan := control.Interface{
		Index:     3,
		Name:      "eth1",
		Flags:     net.FlagUp | net.FlagBroadcast,
		Addresses: []netip.Prefix{netip.MustParsePrefix("203.0.113.10/24")},
	}
	finder := &stubInterfaceFinder{
		interfaces: []control.Interface{defaultIf, myTun, lan},
	}
	monitor := &stubDefaultInterfaceMonitor{
		defaultIf: &defaultIf,
		myIfs:     []string{"tun0"},
	}
	var exempt atomic.Bool
	type entry struct {
		index  int
		prefix netip.Prefix
	}
	var added []entry
	var removed atomic.Int32

	stop := WatchUDPEgress(UDPEgressOptions{
		Logger:           logger.NOP(),
		Network:          "udp4",
		InterfaceFinder:  finder,
		InterfaceMonitor: monitor,
		IsExempt:         exempt.Load,
	}, func(ifIndex int, prefix netip.Prefix, _ control.Func) (func(), error) {
		added = append(added, entry{index: ifIndex, prefix: prefix})
		return func() { removed.Add(1) }, nil
	})
	if len(added) != 1 || added[0].index != 3 || added[0].prefix != lan.Addresses[0] {
		t.Fatalf("expected only eth1 (idx 3), excluding default eth0 and MyInterfaces tun0; got %+v", added)
	}

	// Changing interface index for the same prefix must remove old member and add the new one.
	lanMoved := lan
	lanMoved.Index = 9
	finder.setInterfaces([]control.Interface{defaultIf, myTun, lanMoved})
	if removed.Load() != 1 || len(added) != 2 || added[1].index != 9 {
		t.Fatalf("interface index update mismatch: removed=%d added=%+v", removed.Load(), added)
	}

	// Toggling exempt removes active members; clearing restores them.
	exempt.Store(true)
	finder.setInterfaces([]control.Interface{defaultIf, myTun, lanMoved})
	if removed.Load() != 2 {
		t.Fatalf("exempt=true removed=%d, want 2", removed.Load())
	}
	exempt.Store(false)
	finder.setInterfaces([]control.Interface{defaultIf, myTun, lanMoved})
	if len(added) != 3 || added[2].index != 9 {
		t.Fatalf("exempt=false restore mismatch: added=%+v", added)
	}

	// Repeated stop must clean up exactly once.
	stop()
	stop()
	if removed.Load() != 3 {
		t.Fatalf("final removed=%d, want 3", removed.Load())
	}
}

func TestUDPEgressConnMemberLifecycleCallback(t *testing.T) {
	listenCfg := net.ListenConfig{Control: control.ReuseAddr()}
	rawAnchor, err := listenCfg.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	anchor := rawAnchor.(*net.UDPConn)
	var created, cleaned, fdAlive atomic.Int32
	conn := NewUDPEgressConn(anchor, UDPEgressOptions{
		Logger:          logger.NOP(),
		Network:         "udp4",
		InterfaceFinder: &stubInterfaceFinder{},
		OnMemberCreated: func(member *net.UDPConn) (func(), error) {
			created.Add(1)
			return func() {
				raw, rawErr := member.SyscallConn()
				if rawErr == nil {
					var alive bool
					if ctrlErr := raw.Control(func(fd uintptr) {
						alive = fd != ^uintptr(0)
					}); ctrlErr == nil && alive {
						fdAlive.Add(1)
					}
				}
				cleaned.Add(1)
			}, nil
		},
	}).(*udpEgressConn)
	t.Cleanup(func() { _ = conn.Close() })

	// Add a loopback member directly (same path WatchUDPEgress invokes).
	remove, err := conn.addMember(0, netip.MustParsePrefix("127.0.0.1/32"), control.ReuseAddr())
	if err != nil {
		t.Fatalf("addMember failed: %v", err)
	}
	if created.Load() != 1 {
		t.Fatalf("created = %d, want 1", created.Load())
	}
	remove()
	if cleaned.Load() != 1 || fdAlive.Load() != 1 {
		t.Fatalf("cleanup mismatch: cleaned=%d fdAlive=%d", cleaned.Load(), fdAlive.Load())
	}
}

func TestUDPEgressConnMemberLifecycleErrorClosesSocket(t *testing.T) {
	listenCfg := net.ListenConfig{Control: control.ReuseAddr()}
	rawAnchor, err := listenCfg.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	anchor := rawAnchor.(*net.UDPConn)
	var seen *net.UDPConn
	conn := NewUDPEgressConn(anchor, UDPEgressOptions{
		Logger:          logger.NOP(),
		Network:         "udp4",
		InterfaceFinder: &stubInterfaceFinder{},
		OnMemberCreated: func(member *net.UDPConn) (func(), error) {
			seen = member
			return nil, errors.New("injected register failure")
		},
	}).(*udpEgressConn)
	t.Cleanup(func() { _ = conn.Close() })

	_, err = conn.addMember(0, netip.MustParsePrefix("127.0.0.1/32"), control.ReuseAddr())
	if err == nil {
		t.Fatal("expected addMember to fail when OnMemberCreated returns error")
	}
	if seen == nil {
		t.Fatal("expected OnMemberCreated to be called")
	}
	if members := conn.state.Load(); members != nil && len(*members) != 0 {
		t.Fatalf("expected no published members on error, got %d", len(*members))
	}
	raw, rawErr := seen.SyscallConn()
	if rawErr == nil {
		var fdClosed bool
		ctrlErr := raw.Control(func(fd uintptr) {
			fdClosed = fd == ^uintptr(0)
		})
		if ctrlErr == nil && !fdClosed {
			t.Fatal("expected member UDPConn to be closed after OnMemberCreated error")
		}
	}
}

type gsoPolicy interface {
	DisableGSO() bool
}

func TestUDPEgressConnDisableGSOPropagation(t *testing.T) {
	listenCfg := net.ListenConfig{Control: control.ReuseAddr()}
	rawAnchor, err := listenCfg.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	anchor := rawAnchor.(*net.UDPConn)
	conn := NewUDPEgressConn(anchor, UDPEgressOptions{
		Logger:          logger.NOP(),
		Network:         "udp4",
		InterfaceFinder: &stubInterfaceFinder{},
		DisableGSO:      true,
	}).(*udpEgressConn)
	t.Cleanup(func() { _ = conn.Close() })

	if !conn.DisableGSO() {
		t.Fatal("expected udpEgressConn.DisableGSO() == true")
	}
	if runtime.GOOS == "linux" {
		if policy, loaded := common.Cast[gsoPolicy](conn.anchor.writer); !loaded || !policy.DisableGSO() {
			t.Fatalf("anchor batch writer did not retain DisableGSO policy: loaded=%v", loaded)
		}
	}

	remove, err := conn.addMember(0, netip.MustParsePrefix("127.0.0.1/32"), control.ReuseAddr())
	if err != nil {
		t.Fatalf("addMember failed: %v", err)
	}
	t.Cleanup(remove)
	members := conn.state.Load()
	if members == nil || len(*members) != 1 {
		t.Fatalf("expected 1 member, got %v", members)
	}
	if runtime.GOOS == "linux" {
		if policy, loaded := common.Cast[gsoPolicy]((*members)[0].writer); !loaded || !policy.DisableGSO() {
			t.Fatalf("member batch writer did not retain DisableGSO policy: loaded=%v", loaded)
		}
	}

	// Verify batch writes through udpEgressConn deliver intact packets to loopback receiver.
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	dest := M.SocksaddrFromNet(receiver.LocalAddr()).Unwrap()

	buffers := []*buf.Buffer{buf.As([]byte("egress-gso-0")).ToOwned(), buf.As([]byte("egress-gso-1")).ToOwned()}
	if err := conn.WritePacketBatch(buffers, []M.Socksaddr{dest, dest}); err != nil {
		t.Fatalf("WritePacketBatch failed: %v", err)
	}
	_ = receiver.SetReadDeadline(time.Now().Add(5 * time.Second))
	recvBuf := make([]byte, 64)
	for i, want := range []string{"egress-gso-0", "egress-gso-1"} {
		n, _, err := receiver.ReadFromUDP(recvBuf)
		if err != nil {
			t.Fatalf("ReadFromUDP %d failed: %v", i, err)
		}
		if !bytes.Equal(recvBuf[:n], []byte(want)) {
			t.Fatalf("packet %d = %q, want %q", i, recvBuf[:n], want)
		}
	}
}
