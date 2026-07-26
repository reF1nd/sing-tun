package tun

import (
	"bytes"
	"context"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type selectorTestPort struct {
	Port
	count uint16
}

func (*selectorTestPort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
}
func (*selectorTestPort) PortMTU() uint32 { return 1500 }
func (p *selectorTestPort) PortSelectorRanges(uint8) []SelectorRange {
	return []SelectorRange{{Start: 49152, Count: p.count}}
}
func (*selectorTestPort) ExpandSelectorRanges(uint8) bool { return false }
func (*selectorTestPort) AttachReturn(Return) error       { return nil }
func (*selectorTestPort) DetachReturn(Return) error       { return nil }

type selectorTestHandler struct {
	Handler
	port Port
}

func (h *selectorTestHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	return FlowVerdict{Action: ActionFlow, Port: h.port}
}

type selectorTestWriteback struct{ ForwardWriteback }

func (*selectorTestWriteback) ReturnHeadroom() int { return 0 }

func selectorTestDispatcher(t *testing.T, count uint16) (*ForwardDispatcher, *selectorTestPort) {
	t.Helper()
	port := &selectorTestPort{count: count}
	d := NewForwardDispatcher(&selectorTestHandler{port: port}, &selectorTestWriteback{}, logger.NOP(), 0, UDPNatOptions{Timeout: time.Minute}, time.Minute)
	t.Cleanup(d.Close)
	return d, port
}

func selectorTestStage(d *ForwardDispatcher) *ForwardStage {
	return d.NewStage(nil, func() {})
}

func selectorTestPacket(source string) forwardPacket {
	packet := forwardPacket{ipVersion: 4, protocol: uint8(header.TCPProtocolNumber), source: netip.MustParseAddrPort(source), destination: netip.MustParseAddrPort("198.51.100.1:443"), hasFlow: true, tcpFlags: header.TCPFlagSyn}
	if packet.source.Addr().Is6() {
		packet.ipVersion = 6
		packet.destination = netip.MustParseAddrPort("[2001:db8:2::1]:443")
	}
	return packet
}

func selectorTestInstall(t *testing.T, stage *ForwardStage, source string) *flowEntry {
	t.Helper()
	packet := selectorTestPacket(source)
	var raw []byte
	var tcp header.TCP
	if packet.ipVersion == 4 {
		raw = make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
		ip := header.IPv4(raw)
		ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(raw)), Protocol: uint8(header.TCPProtocolNumber), TTL: 64, SrcAddr: packet.source.Addr(), DstAddr: packet.destination.Addr()})
		tcp = header.TCP(ip.Payload())
	} else {
		raw = make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize)
		ip := header.IPv6(raw)
		ip.Encode(&header.IPv6Fields{PayloadLength: header.TCPMinimumSize, TransportProtocol: header.TCPProtocolNumber, HopLimit: 64, SrcAddr: packet.source.Addr(), DstAddr: packet.destination.Addr()})
		tcp = header.TCP(ip.Payload())
	}
	tcp.Encode(&header.TCPFields{SrcPort: packet.source.Port(), DstPort: packet.destination.Port(), SeqNum: 1, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagSyn, WindowSize: 65535})
	key := packet.flowKey()
	require.True(t, stage.Dispatch(raw))
	// Flow judgment runs asynchronously; install the verdict once it is ready.
	require.Eventually(t, func() bool {
		stage.access.Lock()
		defer stage.access.Unlock()
		return len(stage.judged) > 0
	}, time.Second, time.Millisecond)
	stage.ResumeJudged(func([]byte, ForwardFrameMeta) {})
	stage.access.Lock()
	defer stage.access.Unlock()
	return stage.table[key]
}

func TestForwardNATReclaimsOnExhaustion(t *testing.T) {
	for _, sources := range [][2]string{{"10.0.0.1:49152", "10.0.0.2:49152"}, {"[2001:db8:1::1]:49152", "[2001:db8:1::2]:49152"}} {
		for _, state := range []string{"expired", "aborted", "closed", "tombstone", "active", "reverse active"} {
			t.Run(sources[0]+"/"+state, func(t *testing.T) {
				d, _ := selectorTestDispatcher(t, 1)
				oldStage, newStage := selectorTestStage(d), selectorTestStage(d)
				old := selectorTestInstall(t, oldStage, sources[0])
				require.Equal(t, ActionFlow, old.action)
				oldFlow := old.flow
				oldPacket := selectorTestPacket(sources[0])
				key := oldPacket.flowKey()
				switch state {
				case "expired":
					old.deadline = -1
				case "aborted":
					old.flow.CloseFlow()
				case "closed":
					old.flow.close(FlowCloseReset)
				case "tombstone":
					old.flow.close(FlowCloseReset)
					oldStage.sweep(d.now())
					require.Equal(t, ActionDrop, old.action)
				case "reverse active":
					old.deadline = -1
					old.flow.lastReverse.Store(d.now())
				}
				current := selectorTestInstall(t, newStage, sources[1])
				if state == "active" || state == "reverse active" {
					require.Nil(t, current)
					require.Len(t, newStage.writebackBatch, 1)
					require.Same(t, oldFlow, oldFlow.nat.lookup(oldFlow.reverseKey))
					require.False(t, oldFlow.closed.Load())
					return
				}
				require.NotNil(t, current, "reclaim unusable mappings before rejecting a new flow")
				require.Equal(t, ActionFlow, current.action)
				require.Same(t, current.flow, oldFlow.nat.lookup(oldFlow.reverseKey))
				if state == "closed" || state == "tombstone" {
					entry := oldStage.table[key]
					require.NotNil(t, entry, "reclaim must preserve the forward tombstone")
					require.Equal(t, ActionDrop, entry.action)
					require.Nil(t, entry.flow)
				}
				// Cleanup of the old forward entry must not remove the replacement mapping.
				if entry := oldStage.table[key]; entry != nil {
					oldStage.removeEntry(key, entry, FlowCloseTimeout)
				}
				require.Same(t, current.flow, oldFlow.nat.lookup(oldFlow.reverseKey))
			})
		}
	}
}

func TestForwardNATRetriesAfterCapacityReturns(t *testing.T) {
	d, _ := selectorTestDispatcher(t, 1)
	oldStage, newStage := selectorTestStage(d), selectorTestStage(d)
	old := selectorTestInstall(t, oldStage, "10.0.0.1:49152")
	require.Nil(t, selectorTestInstall(t, newStage, "10.0.0.2:49152"))
	require.Len(t, newStage.writebackBatch, 1, "a full pool must reject the new SYN")
	old.flow.CloseFlow()
	retried := selectorTestInstall(t, newStage, "10.0.0.2:49152")
	require.NotNil(t, retried, "temporary capacity failure must not cache a route rejection")
	require.Equal(t, ActionFlow, retried.action)
}

func TestForwardNATKeepsClosedMappingWhileCapacityAvailable(t *testing.T) {
	d, _ := selectorTestDispatcher(t, 2)
	stage := selectorTestStage(d)
	old := selectorTestInstall(t, stage, "10.0.0.1:49152")
	old.flow.close(FlowCloseReset)
	current := selectorTestInstall(t, stage, "10.0.0.2:49152")
	require.Equal(t, ActionFlow, current.action)
	require.NotEqual(t, old.flow.reverseKey, current.flow.reverseKey)
	require.Same(t, old.flow, old.flow.nat.lookup(old.flow.reverseKey))
}

func TestForwardNATConcurrentExhaustionAcrossStages(t *testing.T) {
	d, port := selectorTestDispatcher(t, 2)
	stages := make([]*ForwardStage, 4)
	for i := range stages {
		stages[i] = selectorTestStage(d)
	}
	var wg sync.WaitGroup
	for i, stage := range stages {
		wg.Go(func() {
			address := netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})
			for j := range 100 {
				source := netip.AddrPortFrom(address, uint16(49152+j)).String()
				selectorTestInstall(t, stage, source)
				packet := selectorTestPacket(source)
				stage.access.Lock()
				if entry := stage.table[packet.flowKey()]; entry != nil && entry.flow != nil {
					entry.flow.close(FlowCloseReset)
				}
				stage.access.Unlock()
			}
		})
	}
	wg.Wait()
	nat := d.natFor(port)
	for i := range nat.shards {
		for _, flow := range nat.shards[i].flows {
			require.NotNil(t, flow, "no unpublished reservation should remain")
		}
	}
}

type reservationTestPort struct {
	selectorTestPort
	access   sync.Mutex
	reserved map[netip.AddrPort]bool
	releases int
}

func (p *reservationTestPort) ReserveSelector(_ uint8, address netip.AddrPort) bool {
	p.access.Lock()
	defer p.access.Unlock()
	if p.reserved[address] {
		return false
	}
	p.reserved[address] = true
	return true
}

func (p *reservationTestPort) ReleaseSelector(_ uint8, address netip.AddrPort) {
	p.access.Lock()
	defer p.access.Unlock()
	delete(p.reserved, address)
	p.releases++
}

func (p *reservationTestPort) WritePackets([][]byte) error {
	return nil
}

func TestForwardNATReclaimSharedSelector(t *testing.T) {
	for _, protocol := range []uint8{uint8(header.TCPProtocolNumber), uint8(header.UDPProtocolNumber)} {
		for _, source := range []string{"10.0.0.1:49152", "[2001:db8:1::1]:49152"} {
			for _, state := range []string{"closed", "aborted", "expired"} {
				t.Run(netip.MustParseAddrPort(source).String()+"/"+strconv.Itoa(int(protocol))+"/"+state, func(t *testing.T) {
					port := &reservationTestPort{selectorTestPort: selectorTestPort{count: 1}, reserved: make(map[netip.AddrPort]bool)}
					d := NewForwardDispatcher(&selectorTestHandler{port: port}, &selectorTestWriteback{}, logger.NOP(), 0, UDPNatOptions{Timeout: time.Minute}, time.Minute)
					t.Cleanup(d.Close)
					firstStage, secondStage := selectorTestStage(d), selectorTestStage(d)
					firstPacket := selectorTestPacket(source)
					firstPacket.protocol = protocol
					secondPacket := firstPacket
					secondPacket.destination = netip.AddrPortFrom(firstPacket.destination.Addr().Next(), 443)
					install := func(stage *ForwardStage, packet *forwardPacket) *forwardFlow {
						flow, result := stage.createFlow(packet, FlowVerdict{Action: ActionFlow, Port: port})
						require.Equal(t, createFlowOK, result)
						stage.table[packet.flowKey()] = &flowEntry{action: ActionFlow, flow: flow, idle: time.Minute, deadline: d.now() + int64(time.Minute)}
						return flow
					}
					first := install(firstStage, &firstPacket)
					second := install(secondStage, &secondPacket)
					require.Equal(t, first.selectorKey, second.selectorKey)
					if protocol == uint8(header.UDPProtocolNumber) {
						require.Same(t, first.mapping, second.mapping)
					}
					switch state {
					case "closed":
						first.close(FlowCloseReset)
					case "aborted":
						first.CloseFlow()
					default:
						firstStage.table[firstPacket.flowKey()].deadline = -1
					}
					d.reclaimNAT(port)
					require.Nil(t, first.nat.lookup(first.reverseKey))
					require.Same(t, second, second.nat.lookup(second.reverseKey))
					require.Len(t, port.reserved, 1)
					require.Zero(t, port.releases, "a shared selector must stay reserved while a flow is live")
					if protocol == uint8(header.UDPProtocolNumber) {
						require.Equal(t, []*forwardFlow{second}, second.mapping.flows)
						require.Same(t, second, second.mapping.anchor)
					}
					second.CloseFlow()
					d.reclaimNAT(port)
					require.Empty(t, port.reserved)
					require.Equal(t, 1, port.releases)
					require.Empty(t, first.nat.selectors)
					require.Empty(t, first.nat.mappings)
					replacement := install(secondStage, &secondPacket)
					d.reclaimNAT(port)
					if entry := firstStage.table[firstPacket.flowKey()]; entry != nil {
						require.Equal(t, ActionDrop, entry.action)
						firstStage.removeEntry(firstPacket.flowKey(), entry, FlowCloseTimeout)
					}
					require.Same(t, replacement, replacement.nat.lookup(replacement.reverseKey))
					require.Len(t, port.reserved, 1)
					require.Equal(t, 1, port.releases, "old tombstone cleanup must not release a replacement selector")
				})
			}
		}
	}
}

type routedSelectorTestPort struct {
	selectorTestPort
	reserved atomic.Int32
	released atomic.Int32
}

func (*routedSelectorTestPort) RoutedPort() {}

func (p *routedSelectorTestPort) ReserveSelector(uint8, netip.AddrPort) bool {
	p.reserved.Add(1)
	return true
}

func (p *routedSelectorTestPort) ReleaseSelector(uint8, netip.AddrPort) {
	p.released.Add(1)
}

// A routed port keeps client addresses, so selectors run out per client
// address. Reclaiming a closed flow must free its selector exactly once and
// must not touch selector reservations, which routed ports do not take.
func TestForwardNATReclaimsRoutedPort(t *testing.T) {
	port := &routedSelectorTestPort{selectorTestPort: selectorTestPort{count: 1}}
	d := NewForwardDispatcher(&selectorTestHandler{port: port}, &selectorTestWriteback{}, logger.NOP(), 0, UDPNatOptions{Timeout: time.Minute}, time.Minute)
	t.Cleanup(d.Close)
	oldStage, newStage := selectorTestStage(d), selectorTestStage(d)
	old := selectorTestInstall(t, oldStage, "10.0.0.1:1000")
	require.NotNil(t, old)
	require.Equal(t, ActionFlow, old.action)
	nat := old.flow.nat
	require.True(t, nat.routed)
	selectorCount := func() int {
		nat.access.RLock()
		defer nat.access.RUnlock()
		return len(nat.selectors)
	}
	require.Equal(t, 1, selectorCount())

	old.flow.close(FlowCloseReset)
	fresh := selectorTestInstall(t, newStage, "10.0.0.1:1001")
	require.NotNil(t, fresh, "exhausted routed selector was not reclaimed")
	require.Equal(t, ActionFlow, fresh.action)
	require.Equal(t, 1, selectorCount())

	// Later sweeps must not release the reclaimed selector again.
	oldStage.access.Lock()
	oldStage.sweep(d.now() + int64(time.Hour))
	oldStage.access.Unlock()
	require.Equal(t, 1, selectorCount())
	fresh.flow.close(FlowCloseReset)
	newStage.access.Lock()
	newStage.sweep(d.now() + int64(time.Hour))
	newStage.access.Unlock()
	require.Zero(t, selectorCount())
	require.Zero(t, port.reserved.Load())
	require.Zero(t, port.released.Load())
}

type recordingSelectorTestPort struct {
	selectorTestPort
	access  sync.Mutex
	written [][]byte
}

func (p *recordingSelectorTestPort) WritePackets(packets [][]byte) error {
	p.access.Lock()
	defer p.access.Unlock()
	for _, packet := range packets {
		p.written = append(p.written, append([]byte(nil), packet...))
	}
	return nil
}

func (p *recordingSelectorTestPort) takeWritten() [][]byte {
	p.access.Lock()
	defer p.access.Unlock()
	out := p.written
	p.written = nil
	return out
}

func buildFragmentedUDPv4Packets(source netip.AddrPort, destination netip.AddrPort, id uint16, payload []byte) [][]byte {
	full := make([]byte, header.UDPMinimumSize+len(payload))
	udp := header.UDP(full)
	udp.Encode(&header.UDPFields{
		SrcPort: source.Port(),
		DstPort: destination.Port(),
		Length:  uint16(len(full)),
	})
	copy(full[header.UDPMinimumSize:], payload)

	split := 16
	first := make([]byte, header.IPv4MinimumSize+split)
	firstIP := header.IPv4(first)
	firstIP.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(first)),
		ID:          id,
		Flags:       header.IPv4FlagMoreFragments,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     source.Addr(),
		DstAddr:     destination.Addr(),
		TTL:         64,
	})
	copy(firstIP.Payload(), full[:split])
	firstIP.SetChecksum(^firstIP.CalculateChecksum())

	second := make([]byte, header.IPv4MinimumSize+len(full)-split)
	secondIP := header.IPv4(second)
	secondIP.Encode(&header.IPv4Fields{
		TotalLength:    uint16(len(second)),
		ID:             id,
		FragmentOffset: uint16(split),
		Protocol:       uint8(header.UDPProtocolNumber),
		SrcAddr:        source.Addr(),
		DstAddr:        destination.Addr(),
		TTL:            64,
	})
	copy(secondIP.Payload(), full[split:])
	secondIP.SetChecksum(^secondIP.CalculateChecksum())
	return [][]byte{first, second}
}

func TestForwardNATFragmentedExhaustion(t *testing.T) {
	payload := []byte("fragmented-udp-nat-exhaustion-test")
	destination := netip.MustParseAddrPort("198.51.100.1:443")

	dispatchFragmented := func(t *testing.T, stage *ForwardStage, source netip.AddrPort, id uint16) int {
		t.Helper()
		frags := buildFragmentedUDPv4Packets(source, destination, id, payload)
		require.True(t, stage.Dispatch(frags[0]))
		require.True(t, stage.Dispatch(frags[1]))
		require.Eventually(t, func() bool {
			stage.access.Lock()
			defer stage.access.Unlock()
			return len(stage.judged) > 0
		}, time.Second, time.Millisecond)
		var unhandled int
		stage.ResumeJudged(func([]byte, ForwardFrameMeta) {
			unhandled++
		})
		stage.Flush()
		return unhandled
	}

	t.Run("reclaim succeeds and forwards held fragments", func(t *testing.T) {
		port := &recordingSelectorTestPort{selectorTestPort: selectorTestPort{count: 1}}
		d := NewForwardDispatcher(&selectorTestHandler{port: port}, &selectorTestWriteback{}, logger.NOP(), 0, UDPNatOptions{Timeout: time.Minute}, time.Minute)
		t.Cleanup(d.Close)
		oldStage, newStage := selectorTestStage(d), selectorTestStage(d)

		oldSrc := netip.MustParseAddrPort("10.0.0.1:49152")
		require.Zero(t, dispatchFragmented(t, oldStage, oldSrc, 0x11))
		require.Len(t, port.takeWritten(), 2)
		oldKey := flowKey{protocol: uint8(header.UDPProtocolNumber), source: oldSrc, destination: destination}
		oldStage.access.Lock()
		oldEntry := oldStage.table[oldKey]
		oldStage.access.Unlock()
		require.NotNil(t, oldEntry)
		oldEntry.flow.CloseFlow()

		newSrc := netip.MustParseAddrPort("10.0.0.2:49152")
		require.Zero(t, dispatchFragmented(t, newStage, newSrc, 0x12))
		require.Len(t, port.takeWritten(), 2, "both first and held continuation fragments must be forwarded after reclaim")
		newStage.access.Lock()
		held := newStage.fragments.held
		entryCount := len(newStage.fragments.entries)
		entry := newStage.table[flowKey{protocol: uint8(header.UDPProtocolNumber), source: newSrc, destination: destination}]
		newStage.access.Unlock()
		require.Zero(t, held)
		require.Zero(t, entryCount)
		require.NotNil(t, entry)
	})

	t.Run("still exhausted drops fragments without caching reject then recovers", func(t *testing.T) {
		port := &recordingSelectorTestPort{selectorTestPort: selectorTestPort{count: 1}}
		writeback := &returnCaptureWriteback{}
		d := NewForwardDispatcher(&selectorTestHandler{port: port}, writeback, logger.NOP(), 0, UDPNatOptions{Timeout: time.Minute}, time.Minute)
		t.Cleanup(d.Close)
		oldStage, newStage := selectorTestStage(d), selectorTestStage(d)

		oldSrc := netip.MustParseAddrPort("10.0.0.1:49152")
		require.Zero(t, dispatchFragmented(t, oldStage, oldSrc, 0x21))
		require.Len(t, port.takeWritten(), 2)
		oldKey := flowKey{protocol: uint8(header.UDPProtocolNumber), source: oldSrc, destination: destination}
		oldStage.access.Lock()
		oldEntry := oldStage.table[oldKey]
		oldStage.access.Unlock()
		require.NotNil(t, oldEntry)

		newSrc := netip.MustParseAddrPort("10.0.0.2:49152")
		require.Zero(t, dispatchFragmented(t, newStage, newSrc, 0x22))
		require.Empty(t, port.takeWritten())
		require.Len(t, writeback.packets, 1)
		newStage.access.Lock()
		held := newStage.fragments.held
		entryCount := len(newStage.fragments.entries)
		entry := newStage.table[flowKey{protocol: uint8(header.UDPProtocolNumber), source: newSrc, destination: destination}]
		newStage.access.Unlock()
		require.Zero(t, held)
		require.Zero(t, entryCount)
		require.Nil(t, entry)

		oldEntry.flow.CloseFlow()
		require.Zero(t, dispatchFragmented(t, newStage, newSrc, 0x23))
		require.Len(t, port.takeWritten(), 2)
		newStage.access.Lock()
		held = newStage.fragments.held
		entryCount = len(newStage.fragments.entries)
		entry = newStage.table[flowKey{protocol: uint8(header.UDPProtocolNumber), source: newSrc, destination: destination}]
		newStage.access.Unlock()
		require.Zero(t, held)
		require.Zero(t, entryCount)
		require.NotNil(t, entry)
	})
}

type inspectorCrossTestHandler struct {
	Handler
	port             Port
	acceptSrc        netip.AddrPort
	inspectorCreates atomic.Int32
	seenPayloads     chan string
	delivered        chan string
	sessionClosed    chan struct{}
	rejectPayload    []byte
}

type recordingTestInspector struct {
	seenPayloads  chan string
	rejectPayload []byte
}

func (i *recordingTestInspector) InspectForward(data []byte) InspectAction {
	i.seenPayloads <- string(data)
	if bytes.Equal(data, i.rejectPayload) {
		return InspectReject
	}
	return InspectContinue
}

func (*recordingTestInspector) InspectReverse([]byte) InspectAction {
	return InspectContinue
}

func (h *inspectorCrossTestHandler) JudgeFlow(_ uint8, source netip.AddrPort, _ netip.AddrPort, _ []byte) FlowVerdict {
	if source == h.acceptSrc {
		return FlowVerdict{
			Action: ActionAccept,
			NewInspector: func() Inspector {
				h.inspectorCreates.Add(1)
				return &recordingTestInspector{
					seenPayloads:  h.seenPayloads,
					rejectPayload: h.rejectPayload,
				}
			},
		}
	}
	return FlowVerdict{Action: ActionFlow, Port: h.port}
}

func (h *inspectorCrossTestHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		defer func() {
			_ = conn.Close()
			if onClose != nil {
				onClose(nil)
			}
			select {
			case h.sessionClosed <- struct{}{}:
			default:
			}
		}()
		for {
			buffer := buf.NewPacket()
			_, err := conn.ReadPacket(buffer)
			if err != nil {
				buffer.Release()
				return
			}
			h.delivered <- string(buffer.Bytes())
			buffer.Release()
		}
	}()
}

func TestForwardNATReclaimPreservesFlowInspector(t *testing.T) {
	port := &reservationTestPort{
		selectorTestPort: selectorTestPort{count: 1},
		reserved:         make(map[netip.AddrPort]bool),
	}
	acceptSrc := netip.MustParseAddrPort("198.18.0.2:50001")
	acceptDst := netip.MustParseAddrPort("203.0.113.10:443")
	handler := &inspectorCrossTestHandler{
		port:          port,
		acceptSrc:     acceptSrc,
		seenPayloads:  make(chan string, 8),
		delivered:     make(chan string, 8),
		sessionClosed: make(chan struct{}, 4),
		rejectPayload: []byte("reject"),
	}
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	t.Cleanup(func() { _ = device.Close() })
	stack, err := NewGo(StackOptions{
		Context:    context.Background(),
		Tun:        device,
		TunOptions: Options{MTU: 1500},
		Handler:    handler,
		Logger:     logger.NOP(),
		UDPTimeout: time.Minute,
	})
	require.NoError(t, err)
	require.NoError(t, stack.Start())
	t.Cleanup(func() { _ = stack.Close() })

	// Occupy the single selector port on a separate stage, then close the flow so
	// a new forwarded flow on the Go engine's stage must trigger cross-stage reclaim.
	oldStage := selectorTestStage(stack.dispatcher)
	oldEntry := selectorTestInstall(t, oldStage, "10.0.0.1:49152")
	require.NotNil(t, oldEntry)
	require.Equal(t, ActionFlow, oldEntry.action)
	oldEntry.flow.CloseFlow()

	// Send the first packet of an ActionAccept + NewInspector UDP flow and wait
	// until its accept cache entry and inspector are installed before triggering
	// cross-stage NAT reclaim, proving the reclaim preserves existing accept entries.
	sendUDP := func(payload []byte, id uint16) {
		pkt := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(payload))
		goEncodeUDPPacket(pkt, 4, acceptSrc, acceptDst, payload, id)
		writeErr := device.WriteBuffers([]*buf.Buffer{buf.As(pkt)})
		require.NoError(t, writeErr)
	}
	sendUDP([]byte("allow"), 1)

	select {
	case seen := <-handler.seenPayloads:
		require.Equal(t, "allow", seen)
	case <-time.After(2 * time.Second):
		t.Fatal("inspector did not observe initial UDP payload")
	}
	select {
	case got := <-handler.delivered:
		require.Equal(t, "allow", got)
	case <-time.After(2 * time.Second):
		t.Fatal("initial UDP payload was not delivered")
	}

	acceptKey := flowKey{protocol: uint8(header.UDPProtocolNumber), source: acceptSrc, destination: acceptDst}
	stage := stack.engines[0].dispatchStage
	stage.access.Lock()
	acceptEntryBefore := stage.table[acceptKey]
	stage.access.Unlock()
	require.NotNil(t, acceptEntryBefore, "ActionAccept entry must exist before NAT reclaim")
	require.Equal(t, ActionAccept, acceptEntryBefore.action)

	reclaimSrc := netip.MustParseAddrPort("10.0.0.2:49152")
	reclaimDst := netip.MustParseAddrPort("198.51.100.1:443")
	syn := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(syn)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(syn)),
		Protocol:    uint8(header.TCPProtocolNumber),
		TTL:         64,
		SrcAddr:     reclaimSrc.Addr(),
		DstAddr:     reclaimDst.Addr(),
	})
	tcp := header.TCP(ip.Payload())
	tcp.Encode(&header.TCPFields{
		SrcPort:    reclaimSrc.Port(),
		DstPort:    reclaimDst.Port(),
		SeqNum:     1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, reclaimSrc.Addr().AsSlice(), reclaimDst.Addr().AsSlice(), uint16(len(tcp)))
	tcp.SetChecksum(0)
	tcp.SetChecksum(^checksum.Checksum(tcp, pseudo))
	err = device.WriteBuffers([]*buf.Buffer{buf.As(syn)})
	require.NoError(t, err)

	// Confirm the forwarded flow reclaimed the selector port cleanly once while
	// leaving the exact ActionAccept cache entry intact.
	reclaimKey := flowKey{protocol: uint8(header.TCPProtocolNumber), source: reclaimSrc, destination: reclaimDst}
	require.Eventually(t, func() bool {
		stage.access.Lock()
		defer stage.access.Unlock()
		reclaimed := stage.table[reclaimKey]
		return reclaimed != nil && reclaimed.action == ActionFlow
	}, 2*time.Second, 2*time.Millisecond)

	stage.access.Lock()
	acceptEntryAfter := stage.table[acceptKey]
	stage.access.Unlock()
	require.Same(t, acceptEntryBefore, acceptEntryAfter, "reclaimNAT must preserve the existing ActionAccept entry")
	port.access.Lock()
	releases := port.releases
	port.access.Unlock()
	require.Equal(t, 1, releases, "reclaimed selector must be released exactly once")
	require.Equal(t, int32(1), handler.inspectorCreates.Load(), "inspector must be created once per accepted flow")

	// Reject on the next packet and confirm the rejected payload is dropped and
	// the UDP session closes immediately without recreating the inspector.
	sendUDP([]byte("reject"), 2)
	select {
	case seen := <-handler.seenPayloads:
		require.Equal(t, "reject", seen)
	case <-time.After(2 * time.Second):
		t.Fatal("inspector did not observe rejecting UDP payload")
	}
	select {
	case <-handler.sessionClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("UDP session did not close after inspector rejection")
	}
	select {
	case unexpected := <-handler.delivered:
		t.Fatalf("unexpected delivery of rejected payload: %q", unexpected)
	default:
	}
	require.Equal(t, int32(1), handler.inspectorCreates.Load(), "inspector must be created only once for the session")
}

type countingExpandPort struct {
	selectorTestPort
	expandCalls atomic.Int32
}

func (p *countingExpandPort) ExpandSelectorRanges(uint8) bool {
	p.expandCalls.Add(1)
	return false
}

type gatedVerdictHandler struct {
	Handler
	verdict  FlowVerdict
	started  chan struct{}
	release  chan struct{}
	startHit sync.Once
}

func (h *gatedVerdictHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	h.startHit.Do(func() {
		close(h.started)
	})
	<-h.release
	return h.verdict
}

func selectorTestTCPRaw(source string, flags header.TCPFlags, seq uint32) []byte {
	packet := selectorTestPacket(source)
	raw := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(raw)),
		Protocol:    uint8(header.TCPProtocolNumber),
		TTL:         64,
		SrcAddr:     packet.source.Addr(),
		DstAddr:     packet.destination.Addr(),
	})
	tcp := header.TCP(ip.Payload())
	tcp.Encode(&header.TCPFields{
		SrcPort:    packet.source.Port(),
		DstPort:    packet.destination.Port(),
		SeqNum:     seq,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	return raw
}

func TestForwardNATMultipleHeldPacketsExhaustedRetriesOnce(t *testing.T) {
	port := &countingExpandPort{selectorTestPort: selectorTestPort{count: 1}}
	setupHandler := &selectorTestHandler{port: port}
	var activeHandler atomic.Pointer[Handler]
	var h Handler = setupHandler
	activeHandler.Store(&h)
	dispatcher := NewForwardDispatcher(
		&dynamicJudgeHandler{target: &activeHandler},
		&selectorTestWriteback{},
		logger.NOP(),
		0,
		UDPNatOptions{Timeout: time.Minute},
		time.Minute,
	)
	t.Cleanup(dispatcher.Close)

	oldStage, newStage := selectorTestStage(dispatcher), selectorTestStage(dispatcher)
	oldEntry := selectorTestInstall(t, oldStage, "10.0.0.1:49152")
	require.NotNil(t, oldEntry)
	require.Equal(t, ActionFlow, oldEntry.action)
	require.Equal(t, int32(0), port.expandCalls.Load())

	gated := &gatedVerdictHandler{
		verdict: FlowVerdict{Action: ActionFlow, Port: port},
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	var gatedIface Handler = gated
	activeHandler.Store(&gatedIface)

	src := "10.0.0.2:49152"
	packet := selectorTestPacket(src)
	key := packet.flowKey()
	require.True(t, newStage.Dispatch(selectorTestTCPRaw(src, header.TCPFlagSyn, 1)))
	<-gated.started
	require.True(t, newStage.Dispatch(selectorTestTCPRaw(src, header.TCPFlagSyn, 2)))
	require.True(t, newStage.Dispatch(selectorTestTCPRaw(src, header.TCPFlagSyn, 3)))
	close(gated.release)

	require.Eventually(t, func() bool {
		newStage.access.Lock()
		defer newStage.access.Unlock()
		return len(newStage.judged) > 0
	}, time.Second, time.Millisecond)

	newStage.ResumeJudged(func([]byte, ForwardFrameMeta) {})

	require.Len(t, newStage.writebackBatch, 3, "all held packets must be rejected once exhausted")
	require.Equal(t, int32(2), port.expandCalls.Load(), "exhausted judgement must attempt initial allocation and one post-reclaim retry only")
	newStage.access.Lock()
	defer newStage.access.Unlock()
	require.Nil(t, newStage.table[key], "temporary port exhaustion must not cache ActionReject")
	require.Empty(t, newStage.judging)
	require.Zero(t, newStage.held)
}

func TestForwardNATActionAcceptResumePreservesEntry(t *testing.T) {
	gated := &gatedVerdictHandler{
		verdict: FlowVerdict{Action: ActionAccept},
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	dispatcher := NewForwardDispatcher(gated, &selectorTestWriteback{}, logger.NOP(), 0, UDPNatOptions{Timeout: time.Minute}, time.Minute)
	t.Cleanup(dispatcher.Close)
	stage := selectorTestStage(dispatcher)

	src := "10.0.0.3:49152"
	packet := selectorTestPacket(src)
	key := packet.flowKey()
	require.True(t, stage.Dispatch(selectorTestTCPRaw(src, header.TCPFlagSyn, 1)))
	<-gated.started
	require.True(t, stage.Dispatch(selectorTestTCPRaw(src, header.TCPFlagAck, 2)))
	close(gated.release)

	require.Eventually(t, func() bool {
		stage.access.Lock()
		defer stage.access.Unlock()
		return len(stage.judged) > 0
	}, time.Second, time.Millisecond)

	var unhandledCount int
	stage.ResumeJudged(func([]byte, ForwardFrameMeta) {
		unhandledCount++
	})

	require.Equal(t, 2, unhandledCount)
	stage.access.Lock()
	defer stage.access.Unlock()
	entry := stage.table[key]
	require.NotNil(t, entry, "non-SYN packet in the same ActionAccept judgement must not delete the accept entry")
	require.Equal(t, ActionAccept, entry.action)
	require.Empty(t, stage.judging)
	require.Zero(t, stage.held)
}

type dynamicJudgeHandler struct {
	Handler
	target *atomic.Pointer[Handler]
}

func (h *dynamicJudgeHandler) JudgeFlow(protocol uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	return (*h.target.Load()).JudgeFlow(protocol, source, destination, firstPacket)
}

type outerPortReservation struct {
	access     sync.Mutex
	active     map[uint32]int
	reserves   map[uint32]int
	releases   map[uint32]int
	doubleFree int
}

func outerSelectorKey(protocol uint8, address netip.AddrPort) uint32 {
	return uint32(protocol)<<16 | uint32(address.Port())
}

func (r *outerPortReservation) ReserveSelector(protocol uint8, address netip.AddrPort) bool {
	r.access.Lock()
	defer r.access.Unlock()
	key := outerSelectorKey(protocol, address)
	if r.active[key] > 0 {
		return false
	}
	r.active[key] = 1
	r.reserves[key]++
	return true
}

func (r *outerPortReservation) ReleaseSelector(protocol uint8, address netip.AddrPort) {
	r.access.Lock()
	defer r.access.Unlock()
	key := outerSelectorKey(protocol, address)
	if r.active[key] == 0 {
		r.doubleFree++
		return
	}
	delete(r.active, key)
	r.releases[key]++
}

type rangedGoPort struct {
	goStack *Go
	start   uint16
	count   uint16
}

func (p *rangedGoPort) PortAddresses() (netip.Addr, netip.Addr) {
	return p.goStack.PortAddresses()
}

func (p *rangedGoPort) PortMTU() uint32 {
	return p.goStack.PortMTU()
}

func (p *rangedGoPort) ReserveSelector(protocol uint8, address netip.AddrPort) bool {
	return p.goStack.ReserveSelector(protocol, address)
}

func (p *rangedGoPort) ReleaseSelector(protocol uint8, address netip.AddrPort) {
	p.goStack.ReleaseSelector(protocol, address)
}

func (p *rangedGoPort) PortSelectorRanges(uint8) []SelectorRange {
	return []SelectorRange{{Start: p.start, Count: p.count}}
}

func (*rangedGoPort) ExpandSelectorRanges(uint8) bool { return false }
func (*rangedGoPort) AttachReturn(Return) error       { return nil }
func (*rangedGoPort) DetachReturn(Return) error       { return nil }
func (*rangedGoPort) WritePackets([][]byte) error     { return nil }

func (r *outerPortReservation) snapshot(key uint32) (active, reserves, releases, doubleFree int) {
	r.access.Lock()
	defer r.access.Unlock()
	return r.active[key], r.reserves[key], r.releases[key], r.doubleFree
}

func TestForwardNATReclaimWithGoStackPortReservation(t *testing.T) {
	outer := &outerPortReservation{
		active:   make(map[uint32]int),
		reserves: make(map[uint32]int),
		releases: make(map[uint32]int),
	}
	memTun := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	t.Cleanup(func() { _ = memTun.Close() })
	goStack, err := NewGo(StackOptions{
		Context: t.Context(),
		Tun:     memTun,
		TunOptions: Options{
			MTU:          1500,
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/24")},
		},
		Logger:          logger.NOP(),
		UDPTimeout:      time.Minute,
		PortReservation: outer,
	})
	require.NoError(t, err)
	require.NoError(t, goStack.Start())
	t.Cleanup(func() { _ = goStack.Close() })

	const portNum = uint16(49200)
	port := &rangedGoPort{goStack: goStack, start: portNum, count: 1}
	dispatcher := NewForwardDispatcher(&selectorTestHandler{port: port}, &selectorTestWriteback{}, logger.NOP(), 0, UDPNatOptions{Timeout: time.Minute}, time.Minute)
	t.Cleanup(dispatcher.Close)

	tcpKey := outerSelectorKey(uint8(header.TCPProtocolNumber), netip.AddrPortFrom(netip.MustParseAddr("198.18.0.1"), portNum))
	oldStage, newStage := selectorTestStage(dispatcher), selectorTestStage(dispatcher)

	// 1. First forwarded TCP flow acquires selector through Go.ReserveSelector -> outer.ReserveSelector.
	first := selectorTestInstall(t, oldStage, "10.0.0.1:41000")
	require.NotNil(t, first)
	require.Equal(t, ActionFlow, first.action)
	active, reserves, releases, doubleFree := outer.snapshot(tcpKey)
	require.Equal(t, 1, active)
	require.Equal(t, 1, reserves)
	require.Equal(t, 0, releases)
	require.Zero(t, doubleFree)

	// 2. While first flow is closed, installing a second flow on another stage reclaims the
	// exhausted selector via outer.ReleaseSelector (once) and re-reserves it through outer.
	first.flow.close(FlowCloseReset)
	second := selectorTestInstall(t, newStage, "10.0.0.2:41001")
	require.NotNil(t, second, "exhausted Go-backed PortReservation selector was not reclaimed")
	require.Equal(t, ActionFlow, second.action)
	active, reserves, releases, doubleFree = outer.snapshot(tcpKey)
	require.Equal(t, 1, active)
	require.Equal(t, 2, reserves)
	require.Equal(t, 1, releases)
	require.Zero(t, doubleFree)

	// 3. Reclaiming/closing the replacement frees Go + outer exactly once without double-free.
	second.flow.CloseFlow()
	dispatcher.reclaimNAT(port)
	active, _, releases, doubleFree = outer.snapshot(tcpKey)
	require.Zero(t, active)
	require.Equal(t, 2, releases)
	require.Zero(t, doubleFree)

	// 4. When Go stack itself holds the port locally via a UDP socket, forwardNAT cannot steal it;
	// closing the local socket releases outer and allows forwardNAT to acquire the port.
	udpLocal := netip.AddrPortFrom(netip.MustParseAddr("198.18.0.1"), portNum)
	udpKey := outerSelectorKey(uint8(header.UDPProtocolNumber), udpLocal)
	sock, err := goStack.ListenUDP(udpLocal)
	require.NoError(t, err)
	active, reserves, _, _ = outer.snapshot(udpKey)
	require.Equal(t, 1, active)
	require.Equal(t, 1, reserves)

	udpPkt := selectorTestPacket("10.0.0.3:41002")
	udpPkt.protocol = uint8(header.UDPProtocolNumber)
	_, res := newStage.createFlow(&udpPkt, FlowVerdict{Action: ActionFlow, Port: port})
	require.Equal(t, createFlowExhausted, res, "forwardNAT must not steal port held by Go stack")
	active, _, releases, _ = outer.snapshot(udpKey)
	require.Equal(t, 1, active)
	require.Zero(t, releases)

	require.NoError(t, sock.Close())
	require.Eventually(t, func() bool {
		a, _, rel, _ := outer.snapshot(udpKey)
		return a == 0 && rel == 1
	}, 2*time.Second, time.Millisecond)

	udpFlow, res := newStage.createFlow(&udpPkt, FlowVerdict{Action: ActionFlow, Port: port})
	require.Equal(t, createFlowOK, res)
	require.NotNil(t, udpFlow)
	newStage.access.Lock()
	newStage.table[udpPkt.flowKey()] = &flowEntry{action: ActionFlow, flow: udpFlow, idle: time.Minute, deadline: dispatcher.now() + int64(time.Minute)}
	newStage.access.Unlock()
	udpFlow.CloseFlow()
	dispatcher.reclaimNAT(port)
	active, reserves, releases, doubleFree = outer.snapshot(udpKey)
	require.Zero(t, active)
	require.Equal(t, 2, reserves)
	require.Equal(t, 2, releases)
	require.Zero(t, doubleFree)
}
