package tun

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
)

type stubInterfaceFinder struct {
	access     sync.Mutex
	interfaces []control.Interface
	callbacks  list.List[control.InterfaceUpdateCallback]
}

func (f *stubInterfaceFinder) Update() error { return nil }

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

func TestWatchUDPEgressNilMonitorAndFinder(t *testing.T) {
	stop := WatchUDPEgress(UDPEgressOptions{Logger: logger.NOP(), Network: "udp4"}, func(netip.Prefix, control.Func) (func(), error) {
		t.Fatal("add should not be called with nil InterfaceFinder")
		return nil, nil
	})
	stop()

	finder := &stubInterfaceFinder{}
	stop = WatchUDPEgress(UDPEgressOptions{
		Logger:          logger.NOP(),
		Network:         "udp4",
		InterfaceFinder: finder,
	}, func(netip.Prefix, control.Func) (func(), error) {
		return func() {}, nil
	})
	stop()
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
	remove, err := conn.addMember(netip.MustParsePrefix("127.0.0.1/32"), control.ReuseAddr())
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

	_, err = conn.addMember(netip.MustParsePrefix("127.0.0.1/32"), control.ReuseAddr())
	if err == nil {
		t.Fatal("expected addMember to fail when OnMemberCreated returns error")
	}
	if seen == nil {
		t.Fatal("expected OnMemberCreated to be called")
	}
	if _, rawErr := seen.SyscallConn(); rawErr == nil {
		var ctrlErr error
		_ = seen.SetReadDeadline(udpEgressInterrupt)
		if _, _, readErr := seen.ReadFromUDP(make([]byte, 1)); !errors.Is(readErr, net.ErrClosed) {
			t.Fatalf("failed member socket was not closed: readErr=%v ctrlErr=%v", readErr, ctrlErr)
		}
	}
}
