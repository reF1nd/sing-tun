package tun

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
)

type stubEgressInterfaceFinder struct {
	access     sync.Mutex
	interfaces []control.Interface
	callbacks  list.List[control.InterfaceUpdateCallback]
}

func (f *stubEgressInterfaceFinder) Update() error { return nil }

func (f *stubEgressInterfaceFinder) Interfaces() []control.Interface {
	f.access.Lock()
	defer f.access.Unlock()
	return append([]control.Interface(nil), f.interfaces...)
}

func (f *stubEgressInterfaceFinder) setInterfaces(interfaces []control.Interface) {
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

func (f *stubEgressInterfaceFinder) ByName(name string) (*control.Interface, error) {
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

func (f *stubEgressInterfaceFinder) ByIndex(index int) (*control.Interface, error) {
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

func (f *stubEgressInterfaceFinder) ByAddr(addr netip.Addr) (*control.Interface, error) {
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

func (f *stubEgressInterfaceFinder) RegisterInterfaceUpdateCallback(cb control.InterfaceUpdateCallback) *list.Element[control.InterfaceUpdateCallback] {
	f.access.Lock()
	defer f.access.Unlock()
	return f.callbacks.PushBack(cb)
}

func (f *stubEgressInterfaceFinder) UnregisterInterfaceUpdateCallback(el *list.Element[control.InterfaceUpdateCallback]) {
	f.access.Lock()
	defer f.access.Unlock()
	f.callbacks.Remove(el)
}

func findBindableEgressInterface(t *testing.T) control.Interface {
	t.Helper()
	sysIfaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("list net interfaces: %v", err)
	}
	for _, iface := range sysIfaces {
		if iface.Flags&net.FlagUp == 0 ||
			iface.Flags&net.FlagLoopback != 0 ||
			iface.Flags&net.FlagPointToPoint != 0 ||
			iface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, rawAddr := range addrs {
			ipNet, ok := rawAddr.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || !addr.IsGlobalUnicast() {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			prefix := netip.PrefixFrom(addr, ones)
			probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.AsSlice(), Port: 0})
			if err != nil {
				continue
			}
			_ = probe.Close()
			return control.Interface{
				Index:     iface.Index,
				Name:      iface.Name,
				Flags:     iface.Flags,
				Addresses: []netip.Prefix{prefix},
			}
		}
	}
	t.Skip("no bindable non-loopback IPv4 broadcast interface available")
	return control.Interface{}
}

func reserveFreeUDP4Port(t *testing.T, addr netip.Addr) uint16 {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.AsSlice(), Port: 0})
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	_ = conn.Close()
	return port
}

func isUDPConnFDAlive(conn *net.UDPConn) bool {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var alive bool
	ctrlErr := rawConn.Control(func(fd uintptr) {
		alive = fd != 0 && int(fd) >= 0
	})
	return ctrlErr == nil && alive
}

func TestUDPEgressPoolNilDependenciesSafe(t *testing.T) {
	pool := NewUDPEgressPool(UDPEgressPoolOptions{
		Logger:  logger.NOP(),
		Network: "udp4",
	})
	if pool.SetEgressPort(12345) {
		t.Fatal("expected SetEgressPort without InterfaceFinder to return false")
	}
	pool.Close()
	pool.Close()

	finder := &stubEgressInterfaceFinder{}
	pool2 := NewUDPEgressPool(UDPEgressPoolOptions{
		Logger:          logger.NOP(),
		Network:         "udp4",
		InterfaceFinder: finder,
	})
	if pool2.SetEgressPort(12345) {
		t.Fatal("expected SetEgressPort with empty interfaces to return false")
	}
	pool2.Close()
	pool2.Close()
}

func TestUDPEgressPoolMemberLifecycleCallback(t *testing.T) {
	iface := findBindableEgressInterface(t)
	finder := &stubEgressInterfaceFinder{interfaces: []control.Interface{iface}}

	var created atomic.Int32
	var cleaned atomic.Int32
	var fdAliveAtCleanup atomic.Bool
	var capturedConn atomic.Pointer[net.UDPConn]

	pool := NewUDPEgressPool(UDPEgressPoolOptions{
		Logger:          logger.NOP(),
		Network:         "udp4",
		InterfaceFinder: finder,
		OnMemberCreated: func(conn *net.UDPConn) (func(), error) {
			created.Add(1)
			capturedConn.Store(conn)
			return func() {
				cleaned.Add(1)
				fdAliveAtCleanup.Store(isUDPConnFDAlive(conn))
			}, nil
		},
	})
	defer pool.Close()

	port1 := reserveFreeUDP4Port(t, iface.Addresses[0].Addr())
	if !pool.SetEgressPort(port1) {
		t.Fatal("expected SetEgressPort to activate member")
	}
	if created.Load() != 1 || cleaned.Load() != 0 {
		t.Fatalf("after initial SetEgressPort: created=%d cleaned=%d, want 1/0", created.Load(), cleaned.Load())
	}
	dest := netip.AddrPortFrom(iface.Addresses[0].Addr(), 5353)
	if pool.LookupEgress(dest) == nil {
		t.Fatal("expected LookupEgress to find active member")
	}

	// Removing interface must run cleanup exactly once while FD is still alive, then close socket.
	finder.setInterfaces(nil)
	if cleaned.Load() != 1 {
		t.Fatalf("after interface removal: cleaned=%d, want 1", cleaned.Load())
	}
	if !fdAliveAtCleanup.Load() {
		t.Fatal("expected socket FD to still be alive during cleanup")
	}
	if pool.LookupEgress(dest) != nil {
		t.Fatal("expected LookupEgress to return nil after interface removal")
	}
	if oldConn := capturedConn.Load(); oldConn == nil || isUDPConnFDAlive(oldConn) {
		t.Fatal("expected removed member socket to be closed after cleanup")
	}

	// Re-adding interface creates a new member; port switch cleans up old and creates new.
	finder.setInterfaces([]control.Interface{iface})
	if created.Load() != 2 || cleaned.Load() != 1 {
		t.Fatalf("after interface restore: created=%d cleaned=%d, want 2/1", created.Load(), cleaned.Load())
	}
	port2 := reserveFreeUDP4Port(t, iface.Addresses[0].Addr())
	for port2 == port1 {
		port2 = reserveFreeUDP4Port(t, iface.Addresses[0].Addr())
	}
	if !pool.SetEgressPort(port2) {
		t.Fatal("expected SetEgressPort switch to activate member")
	}
	if created.Load() != 3 || cleaned.Load() != 2 {
		t.Fatalf("after port switch: created=%d cleaned=%d, want 3/2", created.Load(), cleaned.Load())
	}
	if !fdAliveAtCleanup.Load() {
		t.Fatal("expected socket FD to be alive during port-switch cleanup")
	}

	// SetEgressPort(0) and repeated Close() must clean up once.
	if pool.SetEgressPort(0) {
		t.Fatal("expected SetEgressPort(0) to return false")
	}
	pool.Close()
	pool.Close()
	if cleaned.Load() != 3 {
		t.Fatalf("after Close: cleaned=%d, want 3", cleaned.Load())
	}
	if !fdAliveAtCleanup.Load() {
		t.Fatal("expected socket FD to be alive during final cleanup")
	}
}

func TestUDPEgressPoolMemberCallbackErrorClosesSocket(t *testing.T) {
	iface := findBindableEgressInterface(t)
	finder := &stubEgressInterfaceFinder{interfaces: []control.Interface{iface}}

	var captured *net.UDPConn
	var cleanupCalled atomic.Bool
	pool := NewUDPEgressPool(UDPEgressPoolOptions{
		Logger:          logger.NOP(),
		Network:         "udp4",
		InterfaceFinder: finder,
		OnMemberCreated: func(conn *net.UDPConn) (func(), error) {
			captured = conn
			return func() {
				cleanupCalled.Store(true)
			}, errors.New("register failed")
		},
	})
	defer pool.Close()

	port := reserveFreeUDP4Port(t, iface.Addresses[0].Addr())
	if pool.SetEgressPort(port) {
		t.Fatal("expected SetEgressPort to return false when OnMemberCreated fails")
	}
	if captured == nil {
		t.Fatal("expected OnMemberCreated to be called")
	}
	if cleanupCalled.Load() {
		t.Fatal("cleanup must not be called when OnMemberCreated returns an error")
	}
	if isUDPConnFDAlive(captured) {
		t.Fatal("expected socket to be closed immediately when OnMemberCreated fails")
	}
	var buf [1]byte
	_, err := captured.Read(buf[:])
	if !errors.Is(err, net.ErrClosed) && !errors.Is(err, syscall.EBADF) {
		t.Fatalf("expected closed socket error, got %v", err)
	}
	if pool.LookupEgress(netip.AddrPortFrom(iface.Addresses[0].Addr(), 53)) != nil {
		t.Fatal("failed member must not be published")
	}
}

func TestUDPEgressPoolWithoutCallbackRetainsBehavior(t *testing.T) {
	iface := findBindableEgressInterface(t)
	finder := &stubEgressInterfaceFinder{interfaces: []control.Interface{iface}}

	pool := NewUDPEgressPool(UDPEgressPoolOptions{
		Logger:          logger.NOP(),
		Network:         "udp4",
		InterfaceFinder: finder,
	})
	port := reserveFreeUDP4Port(t, iface.Addresses[0].Addr())
	if !pool.SetEgressPort(port) {
		t.Fatal("expected SetEgressPort without callback to activate member")
	}
	conn := pool.LookupEgress(netip.AddrPortFrom(iface.Addresses[0].Addr(), 53))
	if conn == nil {
		t.Fatal("expected LookupEgress to return active member")
	}
	pool.Close()
	if isUDPConnFDAlive(conn) {
		t.Fatal("expected member socket to be closed after Close")
	}
}
