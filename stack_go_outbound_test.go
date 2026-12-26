package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var outboundBarrierSentinel = []byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe}

type outboundTestFixture struct {
	t         *testing.T
	device    *MemoryTun
	stack     *Go
	outbound  chan []byte
	barrierCh chan struct{}
}

func newOutboundTestFixture(t *testing.T, outboundOnly bool, modify func(*StackOptions)) *outboundTestFixture {
	t.Helper()
	outbound := make(chan []byte, 512)
	barrierCh := make(chan struct{}, 8)
	device := NewMemoryTun(MemoryTunOptions{
		MTU: 1500,
		Outbound: func(packets []*buf.Buffer) {
			for _, pkt := range packets {
				if bytes.Equal(pkt.Bytes(), outboundBarrierSentinel) {
					pkt.Release()
					select {
					case barrierCh <- struct{}{}:
					default:
					}
					continue
				}
				cp := bytes.Clone(pkt.Bytes())
				pkt.Release()
				select {
				case outbound <- cp:
				default:
				}
			}
		},
	})
	t.Cleanup(func() { _ = device.Close() })

	opts := StackOptions{
		Context: t.Context(),
		Tun:     device,
		TunOptions: Options{
			MTU:          1500,
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/24")},
			Inet6Address: []netip.Prefix{netip.MustParsePrefix("fd00:18::1/64")},
		},
		Logger:       logger.NOP(),
		UDPTimeout:   time.Minute,
		OutboundOnly: outboundOnly,
	}
	if modify != nil {
		modify(&opts)
	}
	stack, err := NewGo(opts)
	if err != nil {
		t.Fatalf("NewGo: %v", err)
	}
	if err := stack.Start(); err != nil {
		t.Fatalf("stack.Start: %v", err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	return &outboundTestFixture{
		t:         t,
		device:    device,
		stack:     stack,
		outbound:  outbound,
		barrierCh: barrierCh,
	}
}

func (f *outboundTestFixture) inject(packets ...[]byte) {
	f.t.Helper()
	buffers := make([]*buf.Buffer, len(packets))
	for i, raw := range packets {
		b := buf.NewSize(len(raw))
		_, _ = b.Write(raw)
		buffers[i] = b
	}
	if err := f.device.WriteBuffers(buffers); err != nil {
		f.t.Fatalf("WriteBuffers: %v", err)
	}
}

// syncBarrier ensures all previously injected packets have been processed by
// the engine by injecting a known connected UDP marker packet and waiting for
// its delivery on a dedicated local port.
func (f *outboundTestFixture) syncBarrier(v6 bool) {
	f.t.Helper()
	var local, remote netip.AddrPort
	if v6 {
		local = netip.MustParseAddrPort("[fd00:18::1]:65001")
		remote = netip.MustParseAddrPort("[2001:db8::99]:65001")
	} else {
		local = netip.MustParseAddrPort("198.18.0.1:65001")
		remote = netip.MustParseAddrPort("203.0.113.99:65001")
	}
	sock, err := f.stack.DialUDP(local, remote)
	if err != nil {
		f.t.Fatalf("barrier DialUDP: %v", err)
	}
	defer sock.Close()
	marker := buildTestUDP(remote, local, []byte("BARRIER"), 0x7777)
	f.inject(marker)
	_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, err := sock.Read(buf)
	if err != nil || string(buf[:n]) != "BARRIER" {
		f.t.Fatalf("barrier read failed: n=%d err=%v", n, err)
	}
	f.syncOutbound()
}

// syncOutbound guarantees that OutboundQueue.loopHandle() has drained and
// delivered every packet enqueued prior to syncBarrier into f.outbound.
func (f *outboundTestFixture) syncOutbound() {
	f.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		f.device.outbound.access.Lock()
		empty := f.device.outbound.emptyLocked()
		f.device.outbound.access.Unlock()
		if empty {
			break
		}
		if time.Now().After(deadline) {
			f.t.Fatal("timed out waiting for outbound queue rings to empty")
		}
		time.Sleep(time.Millisecond)
	}
	marker := buf.NewSize(len(outboundBarrierSentinel))
	_, _ = marker.Write(outboundBarrierSentinel)
	f.device.outbound.WriteBuffers([]*buf.Buffer{marker})
	select {
	case <-f.barrierCh:
	case <-time.After(2 * time.Second):
		f.t.Fatal("timed out waiting for outbound queue barrier")
	}
}

func assertNoUDPDelivery(t *testing.T, sock *GoUDPConn, msg string) {
	t.Helper()
	sock.access.Lock()
	queued := sock.queueHead < len(sock.queue)
	pendingErr := sock.pendingErr
	sock.access.Unlock()
	if queued || pendingErr != nil {
		t.Fatalf("%s: unexpected queued=%v pendingErr=%v", msg, queued, pendingErr)
	}
	_ = sock.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	if n, src, err := sock.ReadFromUDPAddrPort(make([]byte, 256)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("%s: expected timeout, got n=%d src=%v err=%v", msg, n, src, err)
	}
}

func (f *outboundTestFixture) drainOutbound() [][]byte {
	var out [][]byte
	for {
		select {
		case pkt := <-f.outbound:
			out = append(out, pkt)
		default:
			return out
		}
	}
}

func (f *outboundTestFixture) waitOutbound(match func([]byte) bool, timeout time.Duration) ([]byte, bool) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		select {
		case pkt := <-f.outbound:
			if match(pkt) {
				return pkt, true
			}
		case <-deadline.C:
			return nil, false
		}
	}
}

func buildTestUDP(src, dst netip.AddrPort, payload []byte, ident uint16) []byte {
	ipVer := uint8(4)
	if src.Addr().Is6() {
		ipVer = 6
	}
	hdrLen := goNetworkHeaderLength(ipVer)
	pkt := make([]byte, hdrLen+header.UDPMinimumSize+len(payload))
	goEncodeUDPPacket(pkt, ipVer, src, dst, payload, ident)
	return pkt
}

func buildTestTCP(src, dst netip.AddrPort, seq, ack uint32, flags header.TCPFlags, window uint16, payload []byte, ident uint16) []byte {
	ipVer := uint8(4)
	if src.Addr().Is6() {
		ipVer = 6
	}
	hdrLen := goNetworkHeaderLength(ipVer)
	tcpLen := header.TCPMinimumSize + len(payload)
	pkt := make([]byte, hdrLen+tcpLen)
	pseudo := goEncodeNetworkHeader(pkt, ipVer, header.TCPProtocolNumber, src.Addr(), dst.Addr(), tcpLen, ident)
	tcpHdr := header.TCP(pkt[hdrLen:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    src.Port(),
		DstPort:    dst.Port(),
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: window,
	})
	copy(tcpHdr[header.TCPMinimumSize:], payload)
	tcpHdr.SetChecksum(^checksum.Checksum(payload, tcpHdr.CalculateChecksum(pseudo)))
	return pkt
}

func buildTestICMPEcho(src, dst netip.Addr, id, seq uint16, payload []byte, ident uint16) []byte {
	if src.Is4() {
		icmpLen := header.ICMPv4MinimumSize + len(payload)
		pkt := make([]byte, header.IPv4MinimumSize+icmpLen)
		goEncodeNetworkHeader(pkt, 4, header.ICMPv4ProtocolNumber, src, dst, icmpLen, ident)
		icmp := header.ICMPv4(pkt[header.IPv4MinimumSize:])
		icmp.SetType(header.ICMPv4Echo)
		icmp.SetCode(0)
		icmp.SetIdent(id)
		icmp.SetSequence(seq)
		copy(icmp.Payload(), payload)
		icmp.SetChecksum(0)
		icmp.SetChecksum(^checksum.Checksum(icmp, 0))
		return pkt
	}
	icmpLen := header.ICMPv6EchoMinimumSize + len(payload)
	pkt := make([]byte, header.IPv6MinimumSize+icmpLen)
	pseudo := goEncodeNetworkHeader(pkt, 6, header.ICMPv6ProtocolNumber, src, dst, icmpLen, ident)
	icmp := header.ICMPv6(pkt[header.IPv6MinimumSize:])
	icmp.SetType(header.ICMPv6EchoRequest)
	icmp.SetCode(0)
	icmp.SetIdent(id)
	icmp.SetSequence(seq)
	copy(icmp.Payload(), payload)
	icmp.SetChecksum(0)
	icmp.SetChecksum(^checksum.Checksum(icmp, pseudo))
	return pkt
}

func buildTestICMPError(outerSrc, outerDst netip.Addr, v4Type header.ICMPv4Type, v4Code header.ICMPv4Code, v6Type header.ICMPv6Type, v6Code header.ICMPv6Code, mtu uint16, embedded []byte, ident uint16) []byte {
	if outerSrc.Is4() {
		icmpLen := header.ICMPv4MinimumSize + len(embedded)
		pkt := make([]byte, header.IPv4MinimumSize+icmpLen)
		goEncodeNetworkHeader(pkt, 4, header.ICMPv4ProtocolNumber, outerSrc, outerDst, icmpLen, ident)
		icmp := header.ICMPv4(pkt[header.IPv4MinimumSize:])
		icmp.SetType(v4Type)
		icmp.SetCode(v4Code)
		if mtu != 0 {
			icmp.SetMTU(mtu)
		}
		copy(icmp[header.ICMPv4MinimumSize:], embedded)
		icmp.SetChecksum(0)
		icmp.SetChecksum(^checksum.Checksum(icmp, 0))
		return pkt
	}
	icmpLen := header.ICMPv6MinimumSize + len(embedded)
	pkt := make([]byte, header.IPv6MinimumSize+icmpLen)
	pseudo := goEncodeNetworkHeader(pkt, 6, header.ICMPv6ProtocolNumber, outerSrc, outerDst, icmpLen, ident)
	icmp := header.ICMPv6(pkt[header.IPv6MinimumSize:])
	icmp.SetType(v6Type)
	icmp.SetCode(v6Code)
	if mtu != 0 {
		icmp.SetMTU(uint32(mtu))
	}
	copy(icmp[header.ICMPv6MinimumSize:], embedded)
	icmp.SetChecksum(0)
	icmp.SetChecksum(^checksum.Checksum(icmp, pseudo))
	return pkt
}

func buildIPv6AtomicFragment(pkt []byte, ident uint32) []byte {
	if len(pkt) < header.IPv6MinimumSize {
		panic("short IPv6 packet")
	}
	nextHdr := pkt[6]
	payload := pkt[header.IPv6MinimumSize:]
	out := make([]byte, header.IPv6MinimumSize+header.IPv6FragmentHeaderSize+len(payload))
	copy(out[:header.IPv6MinimumSize], pkt[:header.IPv6MinimumSize])
	out[6] = uint8(header.IPv6FragmentHeader)
	binary.BigEndian.PutUint16(out[4:6], uint16(header.IPv6FragmentHeaderSize+len(payload)))
	frag := out[header.IPv6MinimumSize:]
	frag[0] = nextHdr
	frag[1] = 0
	binary.BigEndian.PutUint16(frag[2:4], 0) // offset=0, M=0 (atomic fragment)
	binary.BigEndian.PutUint32(frag[4:8], ident)
	copy(frag[header.IPv6FragmentHeaderSize:], payload)
	return out
}

func isTCPRST(pkt []byte, srcPort, dstPort uint16) bool {
	parsed, ok := parseForwardPacket(pkt)
	if !ok || parsed.protocol != uint8(header.TCPProtocolNumber) {
		return false
	}
	return parsed.tcpFlags&header.TCPFlagRst != 0 &&
		parsed.source.Port() == srcPort &&
		parsed.destination.Port() == dstPort
}

func isICMPEchoReply(pkt []byte) bool {
	parsed, ok := parseForwardPacket(pkt)
	if !ok {
		return false
	}
	if parsed.ipVersion == 4 && parsed.protocol == uint8(header.ICMPv4ProtocolNumber) {
		return parsed.icmpType == uint8(header.ICMPv4EchoReply)
	}
	if parsed.ipVersion == 6 && parsed.protocol == uint8(header.ICMPv6ProtocolNumber) {
		return parsed.icmpType == uint8(header.ICMPv6EchoReply)
	}
	return false
}

type nopOutboundTestHandler struct{}

func (nopOutboundTestHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	return FlowVerdict{Action: ActionDrop}
}
func (nopOutboundTestHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}
func (nopOutboundTestHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}
func (nopOutboundTestHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func TestGoOutboundOnlyOptions(t *testing.T) {
	t.Parallel()
	mem := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	t.Cleanup(func() { _ = mem.Close() })

	// Handler != nil rejected by both NewGo and NewStack.
	if _, err := NewGo(StackOptions{Context: t.Context(), Tun: mem, TunOptions: Options{MTU: 1500}, Logger: logger.NOP(), OutboundOnly: true, Handler: nopOutboundTestHandler{}}); err == nil {
		t.Fatal("expected NewGo to reject OutboundOnly with non-nil Handler")
	}
	if _, err := NewStack("go", StackOptions{Context: t.Context(), Tun: mem, TunOptions: Options{MTU: 1500}, Logger: logger.NOP(), OutboundOnly: true, Handler: nopOutboundTestHandler{}}); err == nil {
		t.Fatal("expected NewStack(go) to reject OutboundOnly with non-nil Handler")
	}
	// ForwardMulticast rejected.
	if _, err := NewGo(StackOptions{Context: t.Context(), Tun: mem, TunOptions: Options{MTU: 1500}, Logger: logger.NOP(), OutboundOnly: true, ForwardMulticast: true}); err == nil {
		t.Fatal("expected NewGo to reject OutboundOnly with ForwardMulticast")
	}
	// Non-Go stacks rejected.
	for _, stackName := range []string{"system", "mixed", "gvisor"} {
		if _, err := NewStack(stackName, StackOptions{Context: t.Context(), Tun: mem, TunOptions: Options{MTU: 1500}, Logger: logger.NOP(), OutboundOnly: true}); err == nil || !strings.Contains(err.Error(), "outbound-only") {
			t.Fatalf("expected NewStack(%q) outbound-only rejection error, got %v", stackName, err)
		}
	}
	if _, err := NewSystem(StackOptions{Context: t.Context(), Tun: mem, TunOptions: Options{MTU: 1500}, Logger: logger.NOP(), OutboundOnly: true}); err == nil || !strings.Contains(err.Error(), "outbound-only") {
		t.Fatalf("expected NewSystem outbound-only rejection error, got %v", err)
	}
	// Ethernet MemoryTun rejected.
	ethMem := NewMemoryTun(MemoryTunOptions{MTU: 1500, Ethernet: true})
	t.Cleanup(func() { _ = ethMem.Close() })
	if _, err := NewGo(StackOptions{Context: t.Context(), Tun: ethMem, TunOptions: Options{MTU: 1500}, Logger: logger.NOP(), OutboundOnly: true}); err == nil {
		t.Fatal("expected NewGo to reject OutboundOnly on Ethernet MemoryTun")
	}
	// Ethernet / custom HandleFrame FrameTun rejected.
	ethFrame := NewFrameTun(FrameTunOptions{MTU: 1500, Ethernet: true})
	if _, err := NewGo(StackOptions{Context: t.Context(), Tun: ethFrame, TunOptions: Options{MTU: 1500}, Logger: logger.NOP(), OutboundOnly: true}); err == nil {
		t.Fatal("expected NewGo to reject OutboundOnly on Ethernet FrameTun")
	}
	customFrame := NewFrameTun(FrameTunOptions{MTU: 1500, HandleFrame: func([]byte) ([]byte, bool) { return nil, false }})
	if _, err := NewGo(StackOptions{Context: t.Context(), Tun: customFrame, TunOptions: Options{MTU: 1500}, Logger: logger.NOP(), OutboundOnly: true}); err == nil {
		t.Fatal("expected NewGo to reject OutboundOnly on FrameTun with HandleFrame")
	}

	// Valid creation via NewStack("", ...) with nil Handler and zero UDPTimeout.
	stackIface, err := NewStack("", StackOptions{
		Context:      t.Context(),
		Tun:          mem,
		TunOptions:   Options{MTU: 1500},
		Logger:       logger.NOP(),
		OutboundOnly: true,
	})
	if err != nil {
		t.Fatalf("NewStack outbound-only: %v", err)
	}
	goStack := stackIface.(*Go)
	if goStack.outboundUDPTimeout != defaultUDPTimeout {
		t.Fatalf("expected defaultUDPTimeout %v, got %v", defaultUDPTimeout, goStack.outboundUDPTimeout)
	}
	if err := goStack.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := goStack.ListenTCP(netip.MustParseAddrPort("198.18.0.1:8080")); err == nil {
		t.Fatal("expected ListenTCP to fail in OutboundOnly mode")
	}
	if err := goStack.AttachReturn(nil); err == nil {
		t.Fatal("expected AttachReturn to fail in OutboundOnly mode")
	}
	goStack.ResetNetwork()
	if err := goStack.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := goStack.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestGoOutboundOnlyTCP(t *testing.T) {
	t.Parallel()
	f := newOutboundTestFixture(t, true, nil)
	local := netip.MustParseAddrPort("198.18.0.1:41000")
	remote := netip.MustParseAddrPort("203.0.113.10:443")

	// Unknown TCP packets (SYN, ACK, SYN-ACK, FIN, RST) produce zero outbound frames.
	f.inject(
		buildTestTCP(remote, local, 100, 0, header.TCPFlagSyn, 65535, nil, 1),
		buildTestTCP(remote, local, 101, 200, header.TCPFlagAck, 65535, []byte("ack"), 2),
		buildTestTCP(remote, local, 102, 200, header.TCPFlagSyn|header.TCPFlagAck, 65535, nil, 3),
		buildTestTCP(remote, local, 103, 200, header.TCPFlagFin|header.TCPFlagAck, 65535, nil, 4),
		buildTestTCP(remote, local, 104, 200, header.TCPFlagRst, 0, nil, 5),
	)
	f.syncBarrier(false)
	if leaked := f.drainOutbound(); len(leaked) != 0 {
		t.Fatalf("expected 0 outbound packets for unknown TCP traffic, got %d", len(leaked))
	}

	// Real outbound TCP dial, handshake, bidirectional transfer, colliding pure SYN ignored, and clean close.
	dialDone := make(chan struct {
		conn *GoConn
		err  error
	}, 1)
	go func() {
		conn, err := f.stack.DialTCP(t.Context(), local.Addr(), remote)
		dialDone <- struct {
			conn *GoConn
			err  error
		}{conn: conn, err: err}
	}()

	synPkt, ok := f.waitOutbound(func(p []byte) bool {
		parsed, ok := parseForwardPacket(p)
		return ok && parsed.protocol == uint8(header.TCPProtocolNumber) && parsed.isPureTCPSyn()
	}, 2*time.Second)
	if !ok {
		t.Fatal("timed out waiting for outbound SYN")
	}
	synParsed, _ := parseForwardPacket(synPkt)
	local = synParsed.source
	clientISN := header.TCP(synParsed.transport).SequenceNumber()
	serverISN := uint32(9000)

	// Send SYN-ACK.
	f.inject(buildTestTCP(remote, local, serverISN, clientISN+1, header.TCPFlagSyn|header.TCPFlagAck, 65535, nil, 10))
	res := <-dialDone
	if res.err != nil {
		t.Fatalf("DialTCP: %v", res.err)
	}
	conn := res.conn
	defer conn.Close()

	if !f.stack.HasEndpoint(uint8(header.TCPProtocolNumber), local, remote) {
		t.Fatal("expected HasEndpoint true for established outbound TCP flow")
	}
	if f.stack.HasEndpoint(uint8(header.TCPProtocolNumber), local, netip.MustParseAddrPort("203.0.113.11:443")) {
		t.Fatal("expected HasEndpoint false for unrelated remote TCP")
	}

	// Drain client's handshake ACK.
	f.syncBarrier(false)
	_ = f.drainOutbound()

	// Colliding pure SYN on the exact same 4-tuple must be silently dropped.
	f.inject(buildTestTCP(remote, local, 55555, 0, header.TCPFlagSyn, 65535, nil, 11))
	f.syncBarrier(false)
	if leaked := f.drainOutbound(); len(leaked) != 0 {
		t.Fatalf("expected colliding pure SYN to produce 0 packets, got %d", len(leaked))
	}

	// Send data from client and verify outbound segment, then send server data and read it.
	if _, err := conn.Write([]byte("hello-wg")); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}
	dataPkt, ok := f.waitOutbound(func(p []byte) bool {
		parsed, ok := parseForwardPacket(p)
		return ok && parsed.protocol == uint8(header.TCPProtocolNumber) &&
			bytes.Contains(header.TCP(parsed.transport).Payload(), []byte("hello-wg"))
	}, 2*time.Second)
	if !ok {
		t.Fatal("timed out waiting for outbound TCP data")
	}
	dataParsed, _ := parseForwardPacket(dataPkt)
	nextClientSeq := header.TCP(dataParsed.transport).SequenceNumber() + uint32(len("hello-wg"))

	f.inject(buildTestTCP(remote, local, serverISN+1, nextClientSeq, header.TCPFlagAck|header.TCPFlagPsh, 65535, []byte("reply-wg"), 12))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, 32)
	n, err := conn.Read(reply)
	if err != nil || string(reply[:n]) != "reply-wg" {
		t.Fatalf("conn.Read = %q (%v), want reply-wg", reply[:n], err)
	}

	// Server FIN reaches client cleanly as EOF.
	f.inject(buildTestTCP(remote, local, serverISN+1+uint32(len("reply-wg")), nextClientSeq, header.TCPFlagFin|header.TCPFlagAck, 65535, nil, 13))
	n, err = conn.Read(reply)
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF after peer FIN, got n=%d err=%v", n, err)
	}
}

func TestGoOutboundOnlyFragmentedTCP(t *testing.T) {
	t.Parallel()
	payload := bytes.Repeat([]byte("A"), 64)

	t.Run("IPv4_unknown_non_syn_positive_control_and_silent_drop", func(t *testing.T) {
		t.Parallel()
		local := netip.MustParseAddrPort("198.18.0.1:42000")
		remote := netip.MustParseAddrPort("203.0.113.20:443")
		full := buildTestTCP(remote, local, 1000, 2000, header.TCPFlagAck, 65535, payload, 0x1234)
		frags, ok := fragmentIPv4Packet(header.IPv4(full), 60, 0)
		if !ok || len(frags) < 2 {
			t.Fatalf("fragmentIPv4Packet failed: ok=%v len=%d", ok, len(frags))
		}
		// Reverse order to verify out-of-order reassembly.
		slices.Reverse(frags)

		// Positive control: ordinary stack emits RST after reassembly.
		normal := newOutboundTestFixture(t, false, nil)
		normal.inject(frags...)
		if _, gotRST := normal.waitOutbound(func(p []byte) bool {
			return isTCPRST(p, local.Port(), remote.Port())
		}, 2*time.Second); !gotRST {
			t.Fatal("positive control failed: ordinary stack did not emit RST for fragmented unknown TCP ACK")
		}

		// OutboundOnly stack must emit zero RST.
		strict := newOutboundTestFixture(t, true, nil)
		strict.inject(frags...)
		strict.syncBarrier(false)
		for _, pkt := range strict.drainOutbound() {
			if isTCPRST(pkt, local.Port(), remote.Port()) {
				t.Fatal("OutboundOnly stack emitted RST for fragmented unknown IPv4 TCP ACK")
			}
		}
	})

	t.Run("IPv6_unknown_non_syn_and_atomic_fragment", func(t *testing.T) {
		t.Parallel()
		local := netip.MustParseAddrPort("[fd00:18::1]:42001")
		remote := netip.MustParseAddrPort("[2001:db8::20]:443")
		full := buildTestTCP(remote, local, 1000, 2000, header.TCPFlagAck, 65535, payload, 0)
		frags, ok := fragmentIPv6Packet(header.IPv6(full), 80, 0xabcd0001, 0)
		if !ok || len(frags) < 2 {
			t.Fatalf("fragmentIPv6Packet failed: ok=%v len=%d", ok, len(frags))
		}
		slices.Reverse(frags)
		atomicFrag := buildIPv6AtomicFragment(full, 0xabcd0002)

		// Positive control on ordinary stack.
		normal := newOutboundTestFixture(t, false, nil)
		normal.inject(frags...)
		if _, gotRST := normal.waitOutbound(func(p []byte) bool {
			return isTCPRST(p, local.Port(), remote.Port())
		}, 2*time.Second); !gotRST {
			t.Fatal("positive control failed: ordinary stack did not emit RST for fragmented IPv6 TCP ACK")
		}

		// OutboundOnly stack emits zero RST for both multi-fragment and atomic fragment.
		strict := newOutboundTestFixture(t, true, nil)
		strict.inject(frags...)
		strict.inject(atomicFrag)
		strict.syncBarrier(true)
		for _, pkt := range strict.drainOutbound() {
			if isTCPRST(pkt, local.Port(), remote.Port()) {
				t.Fatal("OutboundOnly stack emitted RST for fragmented IPv6 TCP ACK")
			}
		}
	})

	t.Run("established_outbound_TCP_receives_fragmented_data", func(t *testing.T) {
		t.Parallel()
		f := newOutboundTestFixture(t, true, nil)
		local := netip.MustParseAddrPort("198.18.0.1:42002")
		remote := netip.MustParseAddrPort("203.0.113.21:443")

		dialDone := make(chan *GoConn, 1)
		go func() {
			c, err := f.stack.DialTCP(t.Context(), local.Addr(), remote)
			if err == nil {
				dialDone <- c
			}
		}()
		synPkt, ok := f.waitOutbound(func(p []byte) bool {
			parsed, ok := parseForwardPacket(p)
			return ok && parsed.protocol == uint8(header.TCPProtocolNumber) && parsed.isPureTCPSyn()
		}, 2*time.Second)
		if !ok {
			t.Fatal("timed out waiting for SYN")
		}
		synParsed, _ := parseForwardPacket(synPkt)
		local = synParsed.source
		clientISN := header.TCP(synParsed.transport).SequenceNumber()
		serverISN := uint32(7000)
		f.inject(buildTestTCP(remote, local, serverISN, clientISN+1, header.TCPFlagSyn|header.TCPFlagAck, 65535, nil, 1))
		conn := <-dialDone
		defer conn.Close()

		dataFull := buildTestTCP(remote, local, serverISN+1, clientISN+1, header.TCPFlagAck|header.TCPFlagPsh, 65535, payload, 2)
		frags, ok := fragmentIPv4Packet(header.IPv4(dataFull), 60, 0)
		if !ok || len(frags) < 2 {
			t.Fatalf("fragmentIPv4Packet failed: ok=%v len=%d", ok, len(frags))
		}
		slices.Reverse(frags)
		f.inject(frags...)

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(payload))
		n, err := conn.Read(got)
		if err != nil || !bytes.Equal(got[:n], payload) {
			t.Fatalf("fragmented TCP read mismatch: n=%d err=%v", n, err)
		}
	})
}

func TestGoOutboundOnlyUDPConnected(t *testing.T) {
	t.Parallel()
	f := newOutboundTestFixture(t, true, nil)
	local := netip.MustParseAddrPort("198.18.0.1:43000")
	remote := netip.MustParseAddrPort("203.0.113.30:5353")
	wrongIP := netip.MustParseAddrPort("203.0.113.31:5353")
	wrongPort := netip.MustParseAddrPort("203.0.113.30:5354")

	sock, err := f.stack.DialUDP(local, remote)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer sock.Close()

	if !f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, remote) {
		t.Fatal("expected HasEndpoint true for connected UDP before first write")
	}
	if f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, wrongIP) ||
		f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, wrongPort) {
		t.Fatal("expected HasEndpoint false for wrong connected UDP remote")
	}

	// Wrong IP, wrong port, and fragmented wrong remote must be dropped; exact remote delivered even before first write.
	wrongFragFull := buildTestUDP(wrongIP, local, bytes.Repeat([]byte("X"), 64), 3)
	wrongFrags, ok := fragmentIPv4Packet(header.IPv4(wrongFragFull), 60, 0)
	if !ok || len(wrongFrags) < 2 {
		t.Fatalf("fragmentIPv4Packet failed")
	}
	f.inject(
		buildTestUDP(wrongIP, local, []byte("bad-ip"), 1),
		buildTestUDP(wrongPort, local, []byte("bad-port"), 2),
	)
	f.inject(wrongFrags...)
	f.inject(buildTestUDP(remote, local, []byte("good-connected"), 4))

	_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, src, err := sock.ReadFromUDPAddrPort(buf)
	if err != nil || src != remote || string(buf[:n]) != "good-connected" {
		t.Fatalf("connected UDP read = %q from %v (%v), want good-connected from %v", buf[:n], src, err, remote)
	}
}

func TestGoOutboundOnlyUDPUnconnected(t *testing.T) {
	t.Parallel()
	f := newOutboundTestFixture(t, true, nil)
	local := netip.MustParseAddrPort("198.18.0.1:43100")
	r1 := netip.MustParseAddrPort("203.0.113.40:53")
	r2 := netip.MustParseAddrPort("203.0.113.41:53")
	wrongPort := netip.MustParseAddrPort("203.0.113.40:54")
	spoof := netip.MustParseAddrPort("198.51.100.9:53")

	sock, err := f.stack.ListenUDP(local)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sock.Close()

	// Unsolicited before send must be rejected and HasEndpoint must be false.
	if f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, r1) {
		t.Fatal("expected HasEndpoint false before send")
	}
	f.inject(
		buildTestUDP(r1, local, []byte("too-early"), 1),
		buildTestUDP(spoof, netip.MustParseAddrPort("198.18.0.1:53"), []byte("unknown-port"), 2),
	)
	f.syncBarrier(false)
	if leaked := f.drainOutbound(); len(leaked) != 0 {
		t.Fatalf("expected zero outbound ICMP unreachable on unknown UDP port, got %d", len(leaked))
	}

	// Send to r1 and r2.
	if _, err := sock.WriteToUDPAddrPort([]byte("q1"), r1); err != nil {
		t.Fatalf("WriteTo r1: %v", err)
	}
	if _, err := sock.WriteToUDPAddrPort([]byte("q2"), r2); err != nil {
		t.Fatalf("WriteTo r2: %v", err)
	}
	if !f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, r1) ||
		!f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, r2) {
		t.Fatal("expected HasEndpoint true after send to r1 and r2")
	}
	if f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, wrongPort) ||
		f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, spoof) {
		t.Fatal("expected HasEndpoint false for unauthorized remotes")
	}

	// Inject spoofed, wrong port, zero-length from r1, and payload from r2.
	f.inject(
		buildTestUDP(wrongPort, local, []byte("wrong-port"), 3),
		buildTestUDP(spoof, local, []byte("spoof"), 4),
		buildTestUDP(r1, local, nil, 5),
		buildTestUDP(r2, local, []byte("ans2"), 6),
	)

	_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 64)
	n1, src1, err := sock.ReadFromUDPAddrPort(got)
	if err != nil || src1 != r1 || n1 != 0 {
		t.Fatalf("first read = %q (n=%d) from %v (%v), want empty from %v", got[:n1], n1, src1, err, r1)
	}
	n2, src2, err := sock.ReadFromUDPAddrPort(got)
	if err != nil || src2 != r2 || string(got[:n2]) != "ans2" {
		t.Fatalf("second read = %q from %v (%v), want ans2 from %v", got[:n2], src2, err, r2)
	}
}

func TestGoOutboundOnlyFragmentedUDP(t *testing.T) {
	t.Parallel()
	payload := bytes.Repeat([]byte("U"), 96)

	for _, v6 := range []bool{false, true} {
		name := "IPv4"
		if v6 {
			name = "IPv6"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOutboundTestFixture(t, true, nil)
			var local, authRemote, unauthRemote netip.AddrPort
			if v6 {
				local = netip.MustParseAddrPort("[fd00:18::1]:43200")
				authRemote = netip.MustParseAddrPort("[2001:db8::42]:53")
				unauthRemote = netip.MustParseAddrPort("[2001:db8::43]:53")
			} else {
				local = netip.MustParseAddrPort("198.18.0.1:43200")
				authRemote = netip.MustParseAddrPort("203.0.113.42:53")
				unauthRemote = netip.MustParseAddrPort("203.0.113.43:53")
			}

			sock, err := f.stack.ListenUDP(local)
			if err != nil {
				t.Fatalf("ListenUDP: %v", err)
			}
			defer sock.Close()
			if _, err := sock.WriteToUDPAddrPort([]byte("ping"), authRemote); err != nil {
				t.Fatalf("WriteTo: %v", err)
			}

			fragment := func(raw []byte, id uint32) [][]byte {
				if v6 {
					frags, ok := fragmentIPv6Packet(header.IPv6(raw), 80, id, 0)
					if !ok || len(frags) < 2 {
						t.Fatalf("fragmentIPv6Packet failed")
					}
					slices.Reverse(frags)
					return frags
				}
				frags, ok := fragmentIPv4Packet(header.IPv4(raw), 60, 0)
				if !ok || len(frags) < 2 {
					t.Fatalf("fragmentIPv4Packet failed")
				}
				slices.Reverse(frags)
				return frags
			}

			unauthFrags := fragment(buildTestUDP(unauthRemote, local, bytes.Repeat([]byte("B"), 96), 0x201), 0x201)
			authFrags := fragment(buildTestUDP(authRemote, local, payload, 0x202), 0x202)
			f.inject(unauthFrags...)
			f.inject(authFrags...)

			_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
			got := make([]byte, 256)
			n, src, err := sock.ReadFromUDPAddrPort(got)
			if err != nil || src != authRemote || !bytes.Equal(got[:n], payload) {
				t.Fatalf("fragmented UDP read mismatch: src=%v n=%d err=%v", src, n, err)
			}
		})
	}

	t.Run("expired_before_reassembly_completes", func(t *testing.T) {
		t.Parallel()
		f := newOutboundTestFixture(t, true, func(o *StackOptions) {
			o.UDPTimeout = 50 * time.Millisecond
		})
		local := netip.MustParseAddrPort("198.18.0.1:43205")
		remote := netip.MustParseAddrPort("203.0.113.45:53")
		sock, err := f.stack.ListenUDP(local)
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer sock.Close()
		if _, err := sock.WriteToUDPAddrPort([]byte("q"), remote); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
		frags, ok := fragmentIPv4Packet(header.IPv4(buildTestUDP(remote, local, payload, 0x203)), 60, 0)
		if !ok || len(frags) < 2 {
			t.Fatalf("fragmentIPv4Packet failed")
		}
		// Inject first fragment while authorized, wait past TTL, then inject final fragment.
		f.inject(frags[:len(frags)-1]...)
		f.syncBarrier(false)
		time.Sleep(80 * time.Millisecond)
		f.inject(frags[len(frags)-1])
		f.syncBarrier(false)

		assertNoUDPDelivery(t, sock, "expected expired fragmented UDP to be dropped")
	})
}

func TestGoOutboundOnlyUDPExpiry(t *testing.T) {
	t.Parallel()
	// Deterministic table unit test: exact deadline, refresh on send, no refresh on allows.
	var tbl goUDPRemoteTable
	t0 := time.Unix(1000, 0)
	r1 := netip.MustParseAddrPort("203.0.113.1:53")
	ttl := 5 * time.Second

	tbl.record(r1, t0, ttl)
	if !tbl.allows(r1, t0.Add(4*time.Second)) {
		t.Fatal("expected allowed before deadline")
	}
	// allows must not extend deadline.
	if tbl.allows(r1, t0.Add(5*time.Second)) {
		t.Fatal("expected expired at exact deadline")
	}
	// Re-recording extends deadline.
	tbl.record(r1, t0.Add(3*time.Second), ttl)
	if !tbl.allows(r1, t0.Add(7*time.Second)) {
		t.Fatal("expected renewed deadline to be valid")
	}
	if tbl.allows(r1, t0.Add(8*time.Second)) {
		t.Fatal("expected renewed deadline to expire at t0+8s")
	}

	// Real MemoryTun test: idle engine for longer than UDPTimeout before first send
	// verifies time.Now() is used rather than stale engine coarseTime.
	f := newOutboundTestFixture(t, true, func(o *StackOptions) {
		o.UDPTimeout = 60 * time.Millisecond
	})
	local := netip.MustParseAddrPort("198.18.0.1:43300")
	remote := netip.MustParseAddrPort("203.0.113.50:53")
	sock, err := f.stack.ListenUDP(local)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sock.Close()

	// Leave engine completely idle for longer than TTL so coarseTime becomes older than TTL.
	time.Sleep(100 * time.Millisecond)

	if _, err := sock.WriteToUDPAddrPort([]byte("after-idle"), remote); err != nil {
		t.Fatalf("WriteTo after idle: %v", err)
	}
	f.inject(buildTestUDP(remote, local, []byte("fresh-reply"), 1))
	_ = sock.SetReadDeadline(time.Now().Add(time.Second))
	got := make([]byte, 32)
	n, src, err := sock.ReadFromUDPAddrPort(got)
	if err != nil || src != remote || string(got[:n]) != "fresh-reply" {
		t.Fatalf("reply after idle engine failed: src=%v data=%q err=%v", src, got[:n], err)
	}

	// Wait past TTL without sending; next reply must be dropped.
	time.Sleep(80 * time.Millisecond)
	if f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, remote) {
		t.Fatal("expected HasEndpoint false after TTL expiry")
	}
	f.inject(buildTestUDP(remote, local, []byte("expired-reply"), 2))
	f.syncBarrier(false)
	assertNoUDPDelivery(t, sock, "expected expired reply to be dropped")
}

func TestGoOutboundOnlyUDPCapacity(t *testing.T) {
	t.Parallel()
	var tbl goUDPRemoteTable
	base := time.Unix(2000, 0)
	ttl := 10 * time.Minute

	addrAt := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), uint16(1000+(i%50000)))
	}

	// Fill to exact hard cap.
	for i := range goUDPRemoteLimit {
		tbl.record(addrAt(i), base.Add(time.Duration(i)*time.Millisecond), ttl)
	}
	if len(tbl.entries) != goUDPRemoteLimit || tbl.order.Len() != goUDPRemoteLimit {
		t.Fatalf("expected %d entries, got map=%d list=%d", goUDPRemoteLimit, len(tbl.entries), tbl.order.Len())
	}

	// Refresh entry 0 so entry 1 becomes oldest.
	refreshTime := base.Add(time.Duration(goUDPRemoteLimit) * time.Millisecond)
	tbl.record(addrAt(0), refreshTime, ttl)
	// Insert one more entry; entry 1 must be evicted while entry 0 survives.
	tbl.record(addrAt(goUDPRemoteLimit), refreshTime.Add(time.Millisecond), ttl)
	if len(tbl.entries) != goUDPRemoteLimit || tbl.order.Len() != goUDPRemoteLimit {
		t.Fatalf("hard cap violated: map=%d list=%d", len(tbl.entries), tbl.order.Len())
	}
	if tbl.allows(addrAt(1), refreshTime.Add(2*time.Millisecond)) {
		t.Fatal("expected oldest entry 1 to be evicted")
	}
	if !tbl.allows(addrAt(0), refreshTime.Add(2*time.Millisecond)) {
		t.Fatal("expected refreshed entry 0 to survive eviction")
	}

	// Expired entries (0..4095 except refreshed 0, max deadline base+ttl+4095ms) are purged before evicting live entries.
	afterExpiry := base.Add(ttl + time.Duration(goUDPRemoteLimit-1)*time.Millisecond)
	tbl.record(addrAt(goUDPRemoteLimit+1), afterExpiry, ttl)
	if len(tbl.entries) != 3 { // entry 0 (refreshed), entry goUDPRemoteLimit, entry goUDPRemoteLimit+1
		t.Fatalf("expected expired entries purged leaving 3 live entries, got %d", len(tbl.entries))
	}
}

type interceptPlatformIO struct {
	goPlatformIO
	mu         sync.Mutex
	onDatagram func(packet []byte, meta ForwardFrameMeta, next func([]byte, ForwardFrameMeta) error) error
	onWritePkt func(packet []byte, meta ForwardFrameMeta, next func([]byte, ForwardFrameMeta) error) error
}

func (i *interceptPlatformIO) writeDatagram(packet []byte, meta ForwardFrameMeta) error {
	i.mu.Lock()
	fn := i.onDatagram
	i.mu.Unlock()
	if fn != nil {
		return fn(packet, meta, i.goPlatformIO.writeDatagram)
	}
	return i.goPlatformIO.writeDatagram(packet, meta)
}

func (i *interceptPlatformIO) writePacket(packet []byte, meta ForwardFrameMeta) error {
	i.mu.Lock()
	fn := i.onWritePkt
	i.mu.Unlock()
	if fn != nil {
		return fn(packet, meta, i.goPlatformIO.writePacket)
	}
	return i.goPlatformIO.writePacket(packet, meta)
}

func (i *interceptPlatformIO) setDatagramHook(fn func([]byte, ForwardFrameMeta, func([]byte, ForwardFrameMeta) error) error) {
	i.mu.Lock()
	i.onDatagram = fn
	i.mu.Unlock()
}

func TestGoOutboundOnlyUDPSendFailure(t *testing.T) {
	t.Parallel()
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	t.Cleanup(func() { _ = device.Close() })

	stack, err := NewGo(StackOptions{
		Context:      t.Context(),
		Tun:          device,
		TunOptions:   Options{MTU: 1500},
		Logger:       logger.NOP(),
		UDPTimeout:   time.Minute,
		OutboundOnly: true,
	})
	if err != nil {
		t.Fatalf("NewGo: %v", err)
	}
	var hookIO *interceptPlatformIO
	origFactory := stack.queueFactory
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		queues, err := origFactory(current)
		if err != nil {
			return nil, err
		}
		hookIO = &interceptPlatformIO{goPlatformIO: queues[0]}
		return []goPlatformIO{hookIO}, nil
	}
	if err := stack.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = stack.Close() })

	local := netip.MustParseAddrPort("198.18.0.1:43400")
	rFail := netip.MustParseAddrPort("203.0.113.60:53")
	rDrop := netip.MustParseAddrPort("203.0.113.61:53")
	rBlock := netip.MustParseAddrPort("203.0.113.62:53")
	rOK := netip.MustParseAddrPort("203.0.113.63:53")
	sock, err := stack.ListenUDP(local)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sock.Close()

	// 1. Hard send error must not authorize.
	hardErr := errors.New("injected write error")
	hookIO.setDatagramHook(func([]byte, ForwardFrameMeta, func([]byte, ForwardFrameMeta) error) error {
		return hardErr
	})
	if _, err := sock.WriteToUDPAddrPort([]byte("fail"), rFail); !errors.Is(err, hardErr) {
		t.Fatalf("expected hard error, got %v", err)
	}
	if stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, rFail) {
		t.Fatal("hard write error must not authorize remote")
	}

	// 2. errGoFrameDropped returns nil to caller (existing contract) AND must NOT authorize.
	hookIO.setDatagramHook(func([]byte, ForwardFrameMeta, func([]byte, ForwardFrameMeta) error) error {
		return errGoFrameDropped
	})
	if _, err := sock.WriteToUDPAddrPort([]byte("drop"), rDrop); err != nil {
		t.Fatalf("expected nil on errGoFrameDropped, got %v", err)
	}
	if stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, rDrop) {
		t.Fatal("errGoFrameDropped must not authorize remote")
	}

	// 3. writeDeviceDatagram fragment drop surfaces errGoFrameDropped and must NOT authorize.
	hookIO.setDatagramHook(func(pkt []byte, meta ForwardFrameMeta, _ func([]byte, ForwardFrameMeta) error) error {
		var calls atomic.Int32
		hookIO.mu.Lock()
		hookIO.onWritePkt = func(p []byte, m ForwardFrameMeta, next func([]byte, ForwardFrameMeta) error) error {
			if calls.Add(1) == 2 {
				return errGoFrameDropped
			}
			return next(p, m)
		}
		hookIO.mu.Unlock()
		defer func() {
			hookIO.mu.Lock()
			hookIO.onWritePkt = nil
			hookIO.mu.Unlock()
		}()
		return stack.writeDeviceDatagram(hookIO, pkt, meta)
	})
	if _, err := sock.WriteToUDPAddrPort(make([]byte, 2000), rDrop); err != nil {
		t.Fatalf("expected nil on fragmented drop, got %v", err)
	}
	if stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, rDrop) {
		t.Fatal("fragmented writeDeviceDatagram drop must not authorize remote")
	}

	// 4. Write deadline & oversized payload do not authorize.
	_ = sock.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := sock.WriteToUDPAddrPort([]byte("deadline"), rFail); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline error, got %v", err)
	}
	_ = sock.SetWriteDeadline(time.Time{})
	if _, err := sock.WriteToUDPAddrPort(make([]byte, 65536), rFail); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("expected EMSGSIZE, got %v", err)
	}
	if stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, rFail) {
		t.Fatal("deadline/oversized failure must not authorize remote")
	}

	// 5. Blocked send that eventually fails must NEVER expose a temporary auth window to concurrent replies.
	entered := make(chan struct{})
	release := make(chan struct{})
	hookIO.setDatagramHook(func([]byte, ForwardFrameMeta, func([]byte, ForwardFrameMeta) error) error {
		close(entered)
		<-release
		return hardErr
	})
	writeDone := make(chan error, 1)
	go func() {
		_, wErr := sock.WriteToUDPAddrPort([]byte("blocked-fail"), rBlock)
		writeDone <- wErr
	}()
	<-entered
	// Inject a spoofed reply while writeDatagram is blocked on engine; it cannot be authorized.
	b := buf.NewSize(64)
	_, _ = b.Write(buildTestUDP(rBlock, local, []byte("early-spoof"), 1))
	_ = device.WriteBuffers([]*buf.Buffer{b})
	if stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, rBlock) {
		t.Fatal("blocked in-flight send must not pre-authorize remote")
	}
	close(release)
	if wErr := <-writeDone; !errors.Is(wErr, hardErr) {
		t.Fatalf("expected hardErr, got %v", wErr)
	}
	if stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, rBlock) {
		t.Fatal("failed blocked send must not authorize remote")
	}

	// 6. Successful write immediately followed by reply (even injected inside writeDatagram!) is authorized and delivered.
	hookIO.setDatagramHook(func(pkt []byte, meta ForwardFrameMeta, next func([]byte, ForwardFrameMeta) error) error {
		if err := next(pkt, meta); err != nil {
			return err
		}
		// Inject immediate reply into inbound ring before writeDatagram even returns.
		rb := buf.NewSize(64)
		_, _ = rb.Write(buildTestUDP(rOK, local, []byte("instant-reply"), 2))
		_ = device.WriteBuffers([]*buf.Buffer{rb})
		return nil
	})
	if _, err := sock.WriteToUDPAddrPort([]byte("ok"), rOK); err != nil {
		t.Fatalf("WriteTo rOK: %v", err)
	}
	_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 64)
	n, src, err := sock.ReadFromUDPAddrPort(got)
	if err != nil || src != rOK || string(got[:n]) != "instant-reply" {
		t.Fatalf("instant reply lost: src=%v data=%q err=%v", src, got[:n], err)
	}

	// 7. Subsequent failure on already-authorized remote preserves existing authorization without extending deadline.
	sock.access.Lock()
	priorDeadline := sock.remotes.entries[rOK].Value.deadline
	sock.access.Unlock()
	time.Sleep(5 * time.Millisecond)
	hookIO.setDatagramHook(func([]byte, ForwardFrameMeta, func([]byte, ForwardFrameMeta) error) error {
		return hardErr
	})
	if _, err := sock.WriteToUDPAddrPort([]byte("fail-after-ok"), rOK); !errors.Is(err, hardErr) {
		t.Fatalf("expected hardErr, got %v", err)
	}
	if !stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, rOK) {
		t.Fatal("subsequent send failure must preserve existing authorization")
	}
	sock.access.Lock()
	afterFailDeadline := sock.remotes.entries[rOK].Value.deadline
	sock.access.Unlock()
	if !afterFailDeadline.Equal(priorDeadline) {
		t.Fatalf("subsequent send failure changed deadline from %v to %v", priorDeadline, afterFailDeadline)
	}

	// 8. Write deadline expiring while writeDatagram is blocked on slow path must NOT authorize remote.
	rCancel := netip.MustParseAddrPort("203.0.113.64:53")
	enteredCancel := make(chan struct{})
	releaseCancel := make(chan struct{})
	hookIO.setDatagramHook(func(pkt []byte, meta ForwardFrameMeta, next func([]byte, ForwardFrameMeta) error) error {
		close(enteredCancel)
		<-releaseCancel
		return next(pkt, meta)
	})
	writeCancelDone := make(chan error, 1)
	go func() {
		_, wErr := sock.WriteToUDPAddrPort([]byte("cancel-in-flight"), rCancel)
		writeCancelDone <- wErr
	}()
	<-enteredCancel
	_ = sock.SetWriteDeadline(time.Now())
	if wErr := <-writeCancelDone; !errors.Is(wErr, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded during blocked writeDatagram, got %v", wErr)
	}
	_ = sock.SetWriteDeadline(time.Time{})
	close(releaseCancel)
	hookIO.setDatagramHook(nil)
	// Sync owner engine via a valid send to ensure handleUDPSend completed.
	rSync := netip.MustParseAddrPort("203.0.113.65:53")
	if _, err := sock.WriteToUDPAddrPort([]byte("sync-after-cancel"), rSync); err != nil {
		t.Fatalf("sync write after cancel: %v", err)
	}
	if stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, rCancel) {
		t.Fatal("canceled slow-path writeDatagram must not authorize remote")
	}
	rb := buf.NewSize(64)
	_, _ = rb.Write(buildTestUDP(rCancel, local, []byte("spoof-after-cancel"), 3))
	_ = device.WriteBuffers([]*buf.Buffer{rb})
	barrierSock, err := stack.DialUDP(netip.MustParseAddrPort("198.18.0.1:65002"), netip.MustParseAddrPort("203.0.113.99:65002"))
	if err != nil {
		t.Fatalf("barrier DialUDP: %v", err)
	}
	mb := buf.NewSize(64)
	_, _ = mb.Write(buildTestUDP(netip.MustParseAddrPort("203.0.113.99:65002"), netip.MustParseAddrPort("198.18.0.1:65002"), []byte("OK"), 4))
	_ = device.WriteBuffers([]*buf.Buffer{mb})
	_ = barrierSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := barrierSock.Read(make([]byte, 16)); err != nil {
		t.Fatalf("barrier read: %v", err)
	}
	_ = barrierSock.Close()
	assertNoUDPDelivery(t, sock, "canceled slow-path write must drop subsequent reply")

	// 9. Direct MemoryTun path: write deadline expiring while waiting on socket.access must NOT send or authorize.
	directFixture := newOutboundTestFixture(t, true, nil)
	directLocal := netip.MustParseAddrPort("198.18.0.1:43401")
	directRemote := netip.MustParseAddrPort("203.0.113.66:53")
	directSock, err := directFixture.stack.ListenUDP(directLocal)
	if err != nil {
		t.Fatalf("direct ListenUDP: %v", err)
	}
	defer directSock.Close()
	if !directSock.canDirectAuthorize() {
		t.Fatal("expected direct MemoryTun fixture to use direct authorize path")
	}
	// Hold directSock.access, invoke transmitDirect (representing a writer that already passed
	// entry checks in transmit and is waiting on socket.access), expire writeDeadline, then unlock.
	rawDirectPkt := buildTestUDP(directLocal, directRemote, []byte("direct-deadline-lock"), 5)
	directSock.access.Lock()
	directDone := make(chan error, 1)
	go func() {
		directDone <- directSock.transmitDirect(rawDirectPkt, directRemote)
	}()
	_ = directSock.SetWriteDeadline(time.Now())
	directSock.access.Unlock()
	if wErr := <-directDone; !errors.Is(wErr, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded on direct path lock-wait expiry, got %v", wErr)
	}
	directFixture.syncBarrier(false)
	if leaked := directFixture.drainOutbound(); len(leaked) != 0 {
		t.Fatalf("direct path expired write must emit 0 outbound packets, got %d", len(leaked))
	}
	if directFixture.stack.HasEndpoint(uint8(header.UDPProtocolNumber), directLocal, directRemote) {
		t.Fatal("direct path expired write must not authorize remote")
	}
}

func TestGoOutboundOnlyUDPPortReuse(t *testing.T) {
	t.Parallel()
	f := newOutboundTestFixture(t, true, nil)
	local := netip.MustParseAddrPort("198.18.0.1:43500")
	r1 := netip.MustParseAddrPort("203.0.113.70:53")
	r2 := netip.MustParseAddrPort("203.0.113.71:53")

	s1, err := f.stack.ListenUDP(local)
	if err != nil {
		t.Fatalf("ListenUDP s1: %v", err)
	}
	if _, err := s1.WriteToUDPAddrPort([]byte("q1"), r1); err != nil {
		t.Fatalf("s1.WriteTo: %v", err)
	}
	if !f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, r1) {
		t.Fatal("expected r1 authorized on s1")
	}
	_ = s1.Close()

	s2, err := f.stack.ListenUDP(local)
	if err != nil {
		t.Fatalf("ListenUDP s2: %v", err)
	}
	defer s2.Close()
	if f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, r1) {
		t.Fatal("reused UDP port must not inherit previous socket's authorization")
	}
	if _, err := s2.WriteToUDPAddrPort([]byte("q2"), r2); err != nil {
		t.Fatalf("s2.WriteTo: %v", err)
	}
	f.inject(
		buildTestUDP(r1, local, []byte("stale-from-r1"), 1),
		buildTestUDP(r2, local, []byte("valid-from-r2"), 2),
	)
	_ = s2.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 32)
	n, src, err := s2.ReadFromUDPAddrPort(got)
	if err != nil || src != r2 || string(got[:n]) != "valid-from-r2" {
		t.Fatalf("port reuse read = %q from %v (%v), want valid-from-r2 from %v", got[:n], src, err, r2)
	}
}

func TestGoOutboundOnlyUDPConcurrent(t *testing.T) {
	t.Parallel()
	t.Run("close_race", func(t *testing.T) {
		t.Parallel()
		f := newOutboundTestFixture(t, true, nil)
		local := netip.MustParseAddrPort("198.18.0.1:43600")
		sock, err := f.stack.ListenUDP(local)
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}

		var wg sync.WaitGroup
		for g := range 4 {
			wg.Go(func() {
				for i := range 30 {
					remote := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(100 + g)}), uint16(5000+i))
					_, _ = sock.WriteToUDPAddrPort([]byte("ping"), remote)
					f.inject(buildTestUDP(remote, local, []byte("pong"), uint16(i+1)))
				}
			})
		}
		wg.Go(func() {
			buf := make([]byte, 64)
			for range 60 {
				_ = sock.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
				_, _, err := sock.ReadFromUDPAddrPort(buf)
				if errors.Is(err, net.ErrClosed) {
					return
				}
			}
		})
		wg.Go(func() {
			time.Sleep(10 * time.Millisecond)
			_ = sock.Close()
		})
		wg.Wait()

		// Post-close writes must fail cleanly without hanging or re-authorizing.
		remoteAfter := netip.MustParseAddrPort("203.0.113.200:53")
		if _, err := sock.WriteToUDPAddrPort([]byte("after-close"), remoteAfter); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed after close, got %v", err)
		}
		if f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, remoteAfter) {
			t.Fatal("post-close write must not authorize")
		}
	})

	t.Run("deadline_order_and_eviction_immediate_reply", func(t *testing.T) {
		t.Parallel()
		for _, forceSlowPath := range []bool{false, true} {
			name := "direct_memory"
			if forceSlowPath {
				name = "owner_engine"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				target := netip.MustParseAddrPort("203.0.113.1:53")
				local := netip.MustParseAddrPort("198.18.0.1:43610")
				var device *MemoryTun
				var replySeq atomic.Uint32
				memOpts := MemoryTunOptions{
					MTU:       1500,
					BatchSize: 512,
					Outbound: func(packets []*buf.Buffer) {
						var replies []*buf.Buffer
						for _, pkt := range packets {
							parsed, ok := parseForwardPacket(pkt.Bytes())
							if ok && parsed.protocol == uint8(header.UDPProtocolNumber) && parsed.destination == target {
								payload := bytes.Clone(header.UDP(parsed.transport).Payload())
								replyRaw := buildTestUDP(target, local, payload, uint16(replySeq.Add(1)))
								rb := buf.NewSize(len(replyRaw))
								_, _ = rb.Write(replyRaw)
								replies = append(replies, rb)
							}
							pkt.Release()
						}
						if len(replies) > 0 {
							_ = device.WriteBuffers(replies)
						}
					},
				}
				if forceSlowPath {
					memOpts.Route = func([]byte) *OutboundQueue { return nil }
				}
				device = NewMemoryTun(memOpts)
				t.Cleanup(func() { _ = device.Close() })
				stack, err := NewGo(StackOptions{
					Context:      t.Context(),
					Tun:          device,
					TunOptions:   Options{MTU: 1500},
					Logger:       logger.NOP(),
					UDPTimeout:   time.Minute,
					OutboundOnly: true,
				})
				if err != nil {
					t.Fatalf("NewGo: %v", err)
				}
				if err := stack.Start(); err != nil {
					t.Fatalf("Start: %v", err)
				}
				t.Cleanup(func() { _ = stack.Close() })
				sock, err := stack.ListenUDP(local)
				if err != nil {
					t.Fatalf("ListenUDP: %v", err)
				}
				defer sock.Close()

				// Pre-fill exact cap with target as the oldest entry (front of eviction order).
				base := time.Now().Add(-30 * time.Second)
				sock.access.Lock()
				sock.remotes = &goUDPRemoteTable{}
				sock.remotes.record(target, base, time.Minute)
				for i := 1; i < goUDPRemoteLimit; i++ {
					r := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), uint16(2000+(i%50000)))
					sock.remotes.record(r, base.Add(time.Duration(i)*time.Microsecond), time.Minute)
				}
				sock.access.Unlock()

				// Concurrently churn new remotes (evicting oldest entries) while sending to target
				// and asserting every immediate reply for target is delivered without dropping.
				var churnWG sync.WaitGroup
				for g := range 4 {
					churnWG.Go(func() {
						for i := range 100 {
							r := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 19, byte(g + 1), byte(i + 1)}), uint16(4000+i))
							_, _ = sock.WriteToUDPAddrPort([]byte("churn"), r)
						}
					})
				}
				const rounds = 20
				rbuf := make([]byte, 64)
				for i := range rounds {
					msg := []byte{byte('A' + i)}
					if _, err := sock.WriteToUDPAddrPort(msg, target); err != nil {
						t.Fatalf("WriteTo target round %d: %v", i, err)
					}
					_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, src, err := sock.ReadFromUDPAddrPort(rbuf)
					if err != nil || src != target || !bytes.Equal(rbuf[:n], msg) {
						t.Fatalf("immediate reply lost under eviction churn round %d: src=%v data=%q err=%v", i, src, rbuf[:n], err)
					}
				}
				churnWG.Wait()

				// Verify strict cap and monotonic non-decreasing deadline order in remotes.order.
				sock.access.Lock()
				defer sock.access.Unlock()
				if len(sock.remotes.entries) > goUDPRemoteLimit || len(sock.remotes.entries) != sock.remotes.order.Len() {
					t.Fatalf("remote table invariant broken: map=%d list=%d cap=%d", len(sock.remotes.entries), sock.remotes.order.Len(), goUDPRemoteLimit)
				}
				var prev time.Time
				for elem := sock.remotes.order.Front(); elem != nil; elem = elem.Next() {
					if !prev.IsZero() && prev.After(elem.Value.deadline) {
						t.Fatalf("remote table deadline order regressed: %v > %v", prev, elem.Value.deadline)
					}
					prev = elem.Value.deadline
				}
			})
		}
	})
}

func TestGoOutboundOnlyICMPEcho(t *testing.T) {
	t.Parallel()
	payload := bytes.Repeat([]byte("E"), 64)
	v4Local := netip.MustParseAddr("198.18.0.1")
	v4DNS := netip.MustParseAddr("198.18.0.2")
	v4Remote := netip.MustParseAddr("203.0.113.80")
	v6Local := netip.MustParseAddr("fd00:18::1")
	v6Remote := netip.MustParseAddr("2001:db8::80")

	echo4 := buildTestICMPEcho(v4Remote, v4Local, 1, 1, payload, 1)
	echo4Frags, ok := fragmentIPv4Packet(header.IPv4(echo4), 60, 0)
	if !ok || len(echo4Frags) < 2 {
		t.Fatal("fragmentIPv4Packet echo failed")
	}
	echo6 := buildTestICMPEcho(v6Remote, v6Local, 2, 1, payload, 0)
	echo6Frags, ok := fragmentIPv6Packet(header.IPv6(echo6), 80, 0x7777, 0)
	if !ok || len(echo6Frags) < 2 {
		t.Fatal("fragmentIPv6Packet echo failed")
	}

	// Positive control: ordinary stack replies to local Echo Request.
	normal := newOutboundTestFixture(t, false, nil)
	normal.inject(echo4)
	if _, got := normal.waitOutbound(isICMPEchoReply, 2*time.Second); !got {
		t.Fatal("positive control failed: ordinary stack did not answer ICMPv4 Echo")
	}

	// OutboundOnly must stay silent for IPv4/IPv6 normal + fragmented Echo to TUN, DNS, and arbitrary IP.
	strict := newOutboundTestFixture(t, true, func(o *StackOptions) {
		o.TunOptions.Inet4Address = []netip.Prefix{netip.MustParsePrefix("198.18.0.1/24")}
		o.TunOptions.Inet6Address = []netip.Prefix{netip.MustParsePrefix("fd00:18::1/64")}
		o.TunOptions.DNSMode = DNSModeHijack
	})
	strict.inject(
		echo4,
		buildTestICMPEcho(v4Remote, v4DNS, 1, 2, payload, 2),
		buildTestICMPEcho(v4Remote, netip.MustParseAddr("198.18.0.99"), 1, 3, payload, 3),
		echo6,
	)
	strict.inject(echo4Frags...)
	strict.inject(echo6Frags...)
	strict.syncBarrier(false)
	strict.syncBarrier(true)
	for _, pkt := range strict.drainOutbound() {
		if isICMPEchoReply(pkt) {
			t.Fatal("OutboundOnly stack answered ICMP Echo Request")
		}
	}
}

func TestGoOutboundOnlyICMPError(t *testing.T) {
	t.Parallel()
	f := newOutboundTestFixture(t, true, nil)
	local := netip.MustParseAddrPort("198.18.0.1:43700")
	otherLocal := netip.MustParseAddrPort("198.18.0.9:43700")
	remote := netip.MustParseAddrPort("203.0.113.85:5353")
	router := netip.MustParseAddr("198.51.100.1")

	// 1. Connected UDP receives matching ICMP Port Unreachable -> ECONNREFUSED,
	// while ICMP with mismatched outer dst IP is dropped.
	connUDP, err := f.stack.DialUDP(local, remote)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer connUDP.Close()
	embeddedUDP := buildTestUDP(local, remote, []byte("probe"), 1)
	// Wrong outer destination IP must be ignored.
	f.inject(buildTestICMPError(router, otherLocal.Addr(), header.ICMPv4DstUnreachable, header.ICMPv4PortUnreachable, 0, 0, 0, embeddedUDP, 2))
	f.syncBarrier(false)
	assertNoUDPDelivery(t, connUDP, "expected mismatched outer dst ICMP error to be ignored")
	// Valid outer destination IP delivers ECONNREFUSED.
	f.inject(buildTestICMPError(router, local.Addr(), header.ICMPv4DstUnreachable, header.ICMPv4PortUnreachable, 0, 0, 0, embeddedUDP, 3))
	_ = connUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := connUDP.Read(make([]byte, 32)); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("expected ECONNREFUSED on connected UDP, got %v", err)
	}

	// 2. Unconnected UDP ignores ICMP error.
	unconnLocal := netip.MustParseAddrPort("198.18.0.1:43701")
	unconnUDP, err := f.stack.ListenUDP(unconnLocal)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer unconnUDP.Close()
	_, _ = unconnUDP.WriteToUDPAddrPort([]byte("probe"), remote)
	f.inject(buildTestICMPError(router, unconnLocal.Addr(), header.ICMPv4DstUnreachable, header.ICMPv4PortUnreachable, 0, 0, 0, buildTestUDP(unconnLocal, remote, []byte("probe"), 4), 5))
	f.syncBarrier(false)
	assertNoUDPDelivery(t, unconnUDP, "expected unconnected UDP to ignore ICMP error")

	// 3. TCP SYN_SENT fails dial on matching ICMP Host Unreachable.
	tcpLocal := netip.MustParseAddrPort("198.18.0.1:43702")
	tcpRemote := netip.MustParseAddrPort("203.0.113.86:443")
	dialErrCh := make(chan error, 1)
	go func() {
		c, err := f.stack.DialTCP(t.Context(), tcpLocal.Addr(), tcpRemote)
		if c != nil {
			_ = c.Close()
		}
		dialErrCh <- err
	}()
	synPkt, ok := f.waitOutbound(func(p []byte) bool {
		parsed, ok := parseForwardPacket(p)
		return ok && parsed.protocol == uint8(header.TCPProtocolNumber) && parsed.isPureTCPSyn() && parsed.destination == tcpRemote
	}, 2*time.Second)
	if !ok {
		t.Fatal("timed out waiting for SYN")
	}
	synParsed, _ := parseForwardPacket(synPkt)
	tcpLocal = synParsed.source
	f.inject(buildTestICMPError(router, tcpLocal.Addr(), header.ICMPv4DstUnreachable, header.ICMPv4HostUnreachable, 0, 0, 0, synPkt, 6))
	select {
	case err := <-dialErrCh:
		if !errors.Is(err, syscall.EHOSTUNREACH) {
			t.Fatalf("expected EHOSTUNREACH on SYN_SENT ICMP error, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DialTCP ICMP failure")
	}
}

func TestGoOutboundOnlyPMTUD(t *testing.T) {
	t.Parallel()
	for _, v6 := range []bool{false, true} {
		name := "IPv4"
		if v6 {
			name = "IPv6"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOutboundTestFixture(t, true, nil)
			var local, remote netip.AddrPort
			var router netip.Addr
			if v6 {
				local = netip.MustParseAddrPort("[fd00:18::1]:43800")
				remote = netip.MustParseAddrPort("[2001:db8::88]:443")
				router = netip.MustParseAddr("2001:db8::1")
			} else {
				local = netip.MustParseAddrPort("198.18.0.1:43800")
				remote = netip.MustParseAddrPort("203.0.113.88:443")
				router = netip.MustParseAddr("198.51.100.1")
			}

			dialDone := make(chan *GoConn, 1)
			go func() {
				c, err := f.stack.DialTCP(t.Context(), local.Addr(), remote)
				if err == nil {
					dialDone <- c
				}
			}()
			synPkt, ok := f.waitOutbound(func(p []byte) bool {
				parsed, ok := parseForwardPacket(p)
				return ok && parsed.protocol == uint8(header.TCPProtocolNumber) && parsed.isPureTCPSyn()
			}, 2*time.Second)
			if !ok {
				t.Fatal("timed out waiting for SYN")
			}
			synParsed, _ := parseForwardPacket(synPkt)
			local = synParsed.source
			clientISN := header.TCP(synParsed.transport).SequenceNumber()
			// Include TCP MSS option (1460) in SYN-ACK so initial effectiveMSS > PTB target MTU.
			mssOpt := []byte{2, 4, 0x05, 0xb4}
			ipVer := uint8(4)
			if v6 {
				ipVer = 6
			}
			hdrLen := goNetworkHeaderLength(ipVer)
			tcpLen := header.TCPMinimumSize + len(mssOpt)
			synAck := make([]byte, hdrLen+tcpLen)
			pseudo := goEncodeNetworkHeader(synAck, ipVer, header.TCPProtocolNumber, remote.Addr(), local.Addr(), tcpLen, 1)
			tcpHdr := header.TCP(synAck[hdrLen:])
			tcpHdr.Encode(&header.TCPFields{
				SrcPort:    remote.Port(),
				DstPort:    local.Port(),
				SeqNum:     5000,
				AckNum:     clientISN + 1,
				DataOffset: uint8(tcpLen),
				Flags:      header.TCPFlagSyn | header.TCPFlagAck,
				WindowSize: 65535,
			})
			copy(tcpHdr[header.TCPMinimumSize:], mssOpt)
			tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(pseudo))
			f.inject(synAck)
			conn := <-dialDone
			defer conn.Close()

			beforeMSS := conn.effectiveMSS.Load()
			if beforeMSS <= 1220 {
				t.Fatalf("expected initial effectiveMSS > 1220, got %d", beforeMSS)
			}
			// Write data so sendUnacked < sendNext and get an in-flight segment to embed in PTB.
			if _, err := conn.Write(bytes.Repeat([]byte("P"), 1200)); err != nil {
				t.Fatalf("conn.Write: %v", err)
			}
			segPkt, ok := f.waitOutbound(func(p []byte) bool {
				parsed, ok := parseForwardPacket(p)
				return ok && parsed.protocol == uint8(header.TCPProtocolNumber) && len(header.TCP(parsed.transport).Payload()) > 0
			}, 2*time.Second)
			if !ok {
				t.Fatal("timed out waiting for outbound TCP segment")
			}

			// Invalid sequence number must not lower MSS.
			badSeg := buildTestTCP(local, remote, clientISN+999999, 5001, header.TCPFlagAck, 65535, []byte("x"), 2)
			if v6 {
				f.inject(buildTestICMPError(router, local.Addr(), 0, 0, header.ICMPv6PacketTooBig, 0, 1280, badSeg, 0))
			} else {
				f.inject(buildTestICMPError(router, local.Addr(), header.ICMPv4DstUnreachable, header.ICMPv4FragmentationNeeded, 0, 0, 1200, badSeg, 3))
			}
			f.syncBarrier(v6)
			if got := conn.effectiveMSS.Load(); got != beforeMSS {
				t.Fatalf("invalid sequence PTB changed MSS from %d to %d", beforeMSS, got)
			}

			// Valid PTB lowers effectiveMSS.
			if v6 {
				f.inject(buildTestICMPError(router, local.Addr(), 0, 0, header.ICMPv6PacketTooBig, 0, 1280, segPkt, 0))
			} else {
				f.inject(buildTestICMPError(router, local.Addr(), header.ICMPv4DstUnreachable, header.ICMPv4FragmentationNeeded, 0, 0, 1200, segPkt, 4))
			}
			f.syncBarrier(v6)
			if got := conn.effectiveMSS.Load(); got >= beforeMSS {
				t.Fatalf("expected valid PTB to lower MSS below %d, got %d", beforeMSS, got)
			}
		})
	}
}

func TestGoOutboundOnlyNoForwarding(t *testing.T) {
	t.Parallel()
	f := newOutboundTestFixture(t, true, func(o *StackOptions) {
		o.TunOptions.Inet4LoopbackAddress = []netip.Addr{netip.MustParseAddr("198.18.0.1")}
	})

	// Hairpin loopback TCP, broadcast, multicast, and unknown IP protocol (proto 47 GRE).
	grePkt := make([]byte, header.IPv4MinimumSize+8)
	goEncodeNetworkHeader(grePkt, 4, 47, netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("198.18.0.1"), 8, 9)

	f.inject(
		buildTestTCP(netip.MustParseAddrPort("203.0.113.1:5000"), netip.MustParseAddrPort("198.18.0.1:80"), 1, 0, header.TCPFlagSyn, 65535, nil, 1),
		buildTestUDP(netip.MustParseAddrPort("203.0.113.1:5000"), netip.MustParseAddrPort("198.18.0.255:5353"), []byte("bcast"), 2),
		buildTestUDP(netip.MustParseAddrPort("203.0.113.1:5000"), netip.MustParseAddrPort("224.0.0.251:5353"), []byte("mcast"), 3),
		grePkt,
	)
	f.syncBarrier(false)
	if leaked := f.drainOutbound(); len(leaked) != 0 {
		t.Fatalf("expected 0 outbound packets for hairpin/broadcast/multicast/unknown-proto, got %d", len(leaked))
	}
}

func TestGoOutboundOnlyCrossEngine(t *testing.T) {
	t.Parallel()
	outbound := make(chan []byte, 256)
	newMem := func() *MemoryTun {
		m := NewMemoryTun(MemoryTunOptions{
			MTU: 1500,
			Outbound: func(packets []*buf.Buffer) {
				for _, pkt := range packets {
					cp := bytes.Clone(pkt.Bytes())
					pkt.Release()
					select {
					case outbound <- cp:
					default:
					}
				}
			},
		})
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	mem0 := newMem()
	mem1 := newMem()

	stack, err := NewGo(StackOptions{
		Context:      t.Context(),
		Tun:          mem0,
		TunOptions:   Options{MTU: 1500},
		Logger:       logger.NOP(),
		UDPTimeout:   time.Minute,
		OutboundOnly: true,
	})
	if err != nil {
		t.Fatalf("NewGo: %v", err)
	}
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		return []goPlatformIO{
			&goMemoryIO{goLinkIO: goLinkIO{stack: current}, tun: mem0, handed: make([]*buf.Buffer, 0, 16), blocked: make(map[*OutboundQueue]*goBlockedWriters)},
			&goMemoryIO{goLinkIO: goLinkIO{stack: current}, tun: mem1, handed: make([]*buf.Buffer, 0, 16), blocked: make(map[*OutboundQueue]*goBlockedWriters)},
		}, nil
	}
	if err := stack.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = stack.Close() })

	injectTo := func(m *MemoryTun, raw []byte) {
		b := buf.NewSize(len(raw))
		_, _ = b.Write(raw)
		if err := m.WriteBuffers([]*buf.Buffer{b}); err != nil {
			t.Fatalf("WriteBuffers: %v", err)
		}
	}
	nonOwnerMem := func(owner *goEngine) *MemoryTun {
		if owner == stack.engines[0] {
			return mem1
		}
		return mem0
	}

	// 1. Unconnected UDP socket: send on owner engine, inject reply on non-owner engine.
	udpLocal := netip.MustParseAddrPort("198.18.0.1:44000")
	udpRemote := netip.MustParseAddrPort("203.0.113.90:53")
	udpSock, err := stack.ListenUDP(udpLocal)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udpSock.Close()
	if _, err := udpSock.WriteToUDPAddrPort([]byte("cross"), udpRemote); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	injectTo(nonOwnerMem(udpSock.engine), buildTestUDP(udpRemote, udpLocal, []byte("cross-reply"), 1))
	_ = udpSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 32)
	n, src, err := udpSock.ReadFromUDPAddrPort(got)
	if err != nil || src != udpRemote || string(got[:n]) != "cross-reply" {
		t.Fatalf("cross-engine UDP read = %q from %v (%v)", got[:n], src, err)
	}

	// 2. Connected UDP: ICMP Error injected on non-owner engine reaches owner socket.
	cLocal := netip.MustParseAddrPort("198.18.0.1:44001")
	cRemote := netip.MustParseAddrPort("203.0.113.91:53")
	cSock, err := stack.DialUDP(cLocal, cRemote)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer cSock.Close()
	icmpErr := buildTestICMPError(netip.MustParseAddr("198.51.100.1"), cLocal.Addr(), header.ICMPv4DstUnreachable, header.ICMPv4PortUnreachable, 0, 0, 0, buildTestUDP(cLocal, cRemote, []byte("p"), 2), 3)
	injectTo(nonOwnerMem(cSock.engine), icmpErr)
	_ = cSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := cSock.Read(got); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("expected cross-engine ECONNREFUSED, got %v", err)
	}

	// 3. Outbound TCP flow: SYN-ACK injected on non-owner engine completes dial on owner engine.
	tcpLocal := netip.MustParseAddrPort("198.18.0.1:44002")
	tcpRemote := netip.MustParseAddrPort("203.0.113.92:443")
	dialDone := make(chan *GoConn, 1)
	go func() {
		c, err := stack.DialTCP(t.Context(), tcpLocal.Addr(), tcpRemote)
		if err == nil {
			dialDone <- c
		}
	}()
	var synPkt []byte
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for synPkt == nil {
		select {
		case p := <-outbound:
			if parsed, ok := parseForwardPacket(p); ok && parsed.protocol == uint8(header.TCPProtocolNumber) && parsed.isPureTCPSyn() && parsed.destination == tcpRemote {
				synPkt = p
			}
		case <-deadline.C:
			t.Fatal("timed out waiting for cross-engine SYN")
		}
	}
	synParsed, _ := parseForwardPacket(synPkt)
	tcpLocal = synParsed.source
	clientISN := header.TCP(synParsed.transport).SequenceNumber()
	// Look up owner engine via directory and inject SYN-ACK into the other engine.
	ownerConn := stack.directory.lookup(flowKey{protocol: uint8(header.TCPProtocolNumber), source: tcpRemote, destination: tcpLocal})
	if ownerConn == nil {
		t.Fatal("expected TCP flow in shared directory")
	}
	injectTo(nonOwnerMem(ownerConn.engine), buildTestTCP(tcpRemote, tcpLocal, 8000, clientISN+1, header.TCPFlagSyn|header.TCPFlagAck, 65535, nil, 4))
	select {
	case c := <-dialDone:
		_ = c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cross-engine DialTCP completion")
	}
}

func TestGoOutboundOnlyDisabled(t *testing.T) {
	t.Parallel()
	// Regression: OutboundOnly=false with nil Handler keeps existing behavior.
	f := newOutboundTestFixture(t, false, nil)
	local := netip.MustParseAddrPort("198.18.0.1:45000")
	unsolicited := netip.MustParseAddrPort("198.51.100.77:5353")

	sock, err := f.stack.ListenUDP(local)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sock.Close()
	if !f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), local, unsolicited) {
		t.Fatal("ordinary stack unconnected UDP should match any remote in HasEndpoint")
	}
	f.inject(buildTestUDP(unsolicited, local, []byte("unsolicited-ok"), 1))
	_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 32)
	n, src, err := sock.ReadFromUDPAddrPort(got)
	if err != nil || src != unsolicited || string(got[:n]) != "unsolicited-ok" {
		t.Fatalf("ordinary stack unconnected UDP read = %q from %v (%v)", got[:n], src, err)
	}

	ln, err := f.stack.ListenTCP(netip.MustParseAddrPort("198.18.0.1:45001"))
	if err != nil {
		t.Fatalf("ordinary stack ListenTCP should succeed: %v", err)
	}
	_ = ln.Close()
}

func dialOutboundTestTCP(t *testing.T, f *outboundTestFixture, localIP netip.Addr, remote netip.AddrPort) (conn *GoConn, local netip.AddrPort, clientSeq uint32, serverSeq uint32) {
	t.Helper()
	type dialRes struct {
		conn *GoConn
		err  error
	}
	dialDone := make(chan dialRes, 1)
	go func() {
		c, err := f.stack.DialTCP(t.Context(), localIP, remote)
		dialDone <- dialRes{conn: c, err: err}
	}()
	synPkt, ok := f.waitOutbound(func(pkt []byte) bool {
		if len(pkt) < header.IPv4MinimumSize+header.TCPMinimumSize || pkt[0]>>4 != 4 {
			return false
		}
		ip := header.IPv4(pkt)
		if ip.TransportProtocol() != header.TCPProtocolNumber {
			return false
		}
		tcp := header.TCP(pkt[ip.HeaderLength():])
		return tcp.Flags() == header.TCPFlagSyn && tcp.DestinationPort() == remote.Port()
	}, 2*time.Second)
	if !ok {
		t.Fatal("timed out waiting for outbound SYN")
	}
	ipHdr := header.IPv4(synPkt)
	tcpHdr := header.TCP(synPkt[ipHdr.HeaderLength():])
	local = netip.AddrPortFrom(localIP, tcpHdr.SourcePort())
	clientISN := tcpHdr.SequenceNumber()
	serverISN := uint32(0x41000001)
	f.inject(buildTestTCP(remote, local, serverISN, clientISN+1, header.TCPFlagSyn|header.TCPFlagAck, 65535, nil, 10))
	res := <-dialDone
	if res.err != nil {
		t.Fatalf("DialTCP: %v", res.err)
	}
	f.syncOutbound()
	f.drainOutbound()
	return res.conn, local, clientISN + 1, serverISN + 1
}

func TestGoOutboundOnlyTCPTailDataFINAndRSTDrain(t *testing.T) {
	t.Parallel()
	t.Run("tail_data_with_fin", func(t *testing.T) {
		t.Parallel()
		f := newOutboundTestFixture(t, true, nil)
		localIP := netip.MustParseAddr("198.18.0.1")
		remote := netip.MustParseAddrPort("203.0.113.120:443")
		conn, local, clientSeq, serverSeq := dialOutboundTestTCP(t, f, localIP, remote)
		defer conn.Close()

		payload := []byte("outbound-only-tail-payload")
		f.inject(buildTestTCP(remote, local, serverSeq, clientSeq, header.TCPFlagAck|header.TCPFlagPsh|header.TCPFlagFin, 65535, payload, 11))
		f.syncBarrier(false)

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("ReadAll after tail data + FIN failed: %v (got=%q)", err, got)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("ReadAll = %q, want %q", got, payload)
		}
	})

	t.Run("data_followed_by_rst", func(t *testing.T) {
		t.Parallel()
		f := newOutboundTestFixture(t, true, nil)
		localIP := netip.MustParseAddr("198.18.0.1")
		remote := netip.MustParseAddrPort("203.0.113.121:443")
		conn, local, clientSeq, serverSeq := dialOutboundTestTCP(t, f, localIP, remote)
		defer conn.Close()

		payload := []byte("drain-before-rst")
		f.inject(
			buildTestTCP(remote, local, serverSeq, clientSeq, header.TCPFlagAck|header.TCPFlagPsh, 65535, payload, 12),
			buildTestTCP(remote, local, serverSeq+uint32(len(payload)), clientSeq, header.TCPFlagRst|header.TCPFlagAck, 65535, nil, 13),
		)
		f.syncBarrier(false)

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		bufRead := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, bufRead); err != nil {
			t.Fatalf("ReadFull before RST failed: %v", err)
		}
		if !bytes.Equal(bufRead, payload) {
			t.Fatalf("read = %q, want %q", bufRead, payload)
		}
		_, err := conn.Read(make([]byte, 16))
		if err == nil {
			t.Fatal("expected error after draining data before RST")
		}
		if !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("post-drain read err = %v, want ECONNRESET", err)
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("Close after RST: %v", err)
		}
	})
}

func TestGoOutboundOnlyTCPLingerRetransmittedFINVsUnknownFlow(t *testing.T) {
	t.Parallel()
	f := newOutboundTestFixture(t, true, nil)
	localIP := netip.MustParseAddr("198.18.0.1")
	remote := netip.MustParseAddrPort("203.0.113.122:443")
	conn, local, clientSeq, serverSeq := dialOutboundTestTCP(t, f, localIP, remote)

	// Close locally (sends FIN) and complete remote FIN+ACK so conn enters dead FIN-linger tombstone state.
	if err := conn.Close(); err != nil {
		t.Fatalf("conn.Close: %v", err)
	}
	if _, ok := f.waitOutbound(func(pkt []byte) bool {
		if len(pkt) < header.IPv4MinimumSize+header.TCPMinimumSize || pkt[0]>>4 != 4 {
			return false
		}
		ip := header.IPv4(pkt)
		if ip.TransportProtocol() != header.TCPProtocolNumber {
			return false
		}
		tcp := header.TCP(pkt[ip.HeaderLength():])
		return tcp.Flags()&header.TCPFlagFin != 0 && tcp.SourcePort() == local.Port()
	}, 2*time.Second); !ok {
		t.Fatal("timed out waiting for local FIN")
	}
	f.inject(buildTestTCP(remote, local, serverSeq, clientSeq+1, header.TCPFlagFin|header.TCPFlagAck, 65535, nil, 20))
	f.syncBarrier(false)
	f.drainOutbound()

	// Retransmitted peer FIN on the lingering established flow must still get an ACK (not RST).
	f.inject(buildTestTCP(remote, local, serverSeq, clientSeq+1, header.TCPFlagFin|header.TCPFlagAck, 65535, nil, 21))
	ackPkt, ok := f.waitOutbound(func(pkt []byte) bool {
		if len(pkt) < header.IPv4MinimumSize+header.TCPMinimumSize || pkt[0]>>4 != 4 {
			return false
		}
		ip := header.IPv4(pkt)
		if ip.TransportProtocol() != header.TCPProtocolNumber {
			return false
		}
		tcp := header.TCP(pkt[ip.HeaderLength():])
		return tcp.SourcePort() == local.Port() && tcp.DestinationPort() == remote.Port()
	}, 2*time.Second)
	if !ok {
		t.Fatal("expected lingering flow tombstone to ACK retransmitted FIN")
	}
	ipHdr := header.IPv4(ackPkt)
	tcpHdr := header.TCP(ackPkt[ipHdr.HeaderLength():])
	if tcpHdr.Flags()&header.TCPFlagRst != 0 || tcpHdr.Flags()&header.TCPFlagAck == 0 {
		t.Fatalf("lingering FIN reply flags = %v, want ACK without RST", tcpHdr.Flags())
	}

	// Contrast: unknown TCP flow with FIN+ACK must produce zero outbound packets (no RST).
	f.drainOutbound()
	unknownLocal := netip.AddrPortFrom(localIP, 45999)
	unknownRemote := netip.MustParseAddrPort("203.0.113.123:8443")
	f.inject(buildTestTCP(unknownRemote, unknownLocal, 100, 200, header.TCPFlagFin|header.TCPFlagAck, 65535, nil, 22))
	f.syncBarrier(false)
	if leftover := f.drainOutbound(); len(leftover) != 0 {
		t.Fatalf("unknown flow emitted %d unexpected outbound packets", len(leftover))
	}
}

type testPortReservation struct {
	access       sync.Mutex
	deny         bool
	denyPorts    map[flowSelector]bool
	active       map[flowSelector]int
	reserves     map[flowSelector]int
	releases     map[flowSelector]int
	doubleFree   int
	ranges       []SelectorRange
	expandRanges []SelectorRange
	expandCalls  int
}

type flowSelector struct {
	protocol uint8
	address  netip.AddrPort
}

func (r *testPortReservation) PortSelectorRanges(uint8) []SelectorRange {
	r.access.Lock()
	defer r.access.Unlock()
	return slices.Clone(r.ranges)
}

func (r *testPortReservation) ExpandSelectorRanges(uint8) bool {
	r.access.Lock()
	defer r.access.Unlock()
	r.expandCalls++
	if len(r.expandRanges) == 0 {
		return false
	}
	r.ranges = append(r.ranges, r.expandRanges...)
	r.expandRanges = nil
	return true
}

func (r *testPortReservation) ReserveSelector(protocol uint8, address netip.AddrPort) bool {
	r.access.Lock()
	defer r.access.Unlock()
	key := flowSelector{protocol: protocol, address: address}
	if r.deny || r.denyPorts[key] {
		return false
	}
	if r.active[key] > 0 {
		return false
	}
	r.active[key] = 1
	r.reserves[key]++
	return true
}

func (r *testPortReservation) ReleaseSelector(protocol uint8, address netip.AddrPort) {
	r.access.Lock()
	defer r.access.Unlock()
	key := flowSelector{protocol: protocol, address: address}
	if r.active[key] == 0 {
		r.doubleFree++
		return
	}
	delete(r.active, key)
	r.releases[key]++
}

func TestGoOutboundOnlyPortReservationLifecycle(t *testing.T) {
	t.Parallel()
	localIP := netip.MustParseAddr("198.18.0.1")
	deniedTCP := flowSelector{protocol: uint8(header.TCPProtocolNumber), address: netip.AddrPortFrom(localIP, 47000)}
	res := &testPortReservation{
		denyPorts:    map[flowSelector]bool{deniedTCP: true},
		active:       make(map[flowSelector]int),
		reserves:     make(map[flowSelector]int),
		releases:     make(map[flowSelector]int),
		ranges:       []SelectorRange{{Start: 47000, Count: 1}},
		expandRanges: []SelectorRange{{Start: 47010, Count: 1}},
	}
	f := newOutboundTestFixture(t, true, func(opts *StackOptions) {
		opts.PortReservation = res
	})
	remoteA := netip.MustParseAddrPort("203.0.113.130:53")

	// 1. When external PortReservation denies allocation, both ListenUDP and DialTCP
	// must fail immediately with syscall.EADDRINUSE (not SYN timeout) and leak no directory state.
	res.access.Lock()
	res.deny = true
	res.access.Unlock()
	if _, err := f.stack.ListenUDP(netip.AddrPortFrom(localIP, 47001)); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("denied ListenUDP err = %v, want syscall.EADDRINUSE", err)
	}
	if _, err := f.stack.DialTCP(t.Context(), localIP, netip.MustParseAddrPort("203.0.113.131:443")); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("denied DialTCP err = %v, want syscall.EADDRINUSE", err)
	}
	f.stack.directory.access.RLock()
	flowCount := len(f.stack.directory.flows)
	udpCount := len(f.stack.directory.udpSockets)
	f.stack.directory.access.RUnlock()
	if flowCount != 0 || udpCount != 0 {
		t.Fatalf("denied reservations leaked directory state: flows=%d udp=%d", flowCount, udpCount)
	}
	// Reset expandRanges after denial consumed expansion.
	res.access.Lock()
	res.deny = false
	res.ranges = []SelectorRange{{Start: 47000, Count: 1}}
	res.expandRanges = []SelectorRange{{Start: 47010, Count: 1}}
	res.expandCalls = 0
	res.access.Unlock()

	// 2. TCP Dial expands selector ranges past denied port 47000 onto 47010, and a second
	// DialTCP to a different remote shares local port 47010 without double-reserving outer port.
	remoteB1 := netip.MustParseAddrPort("203.0.113.132:443")
	remoteB2 := netip.MustParseAddrPort("203.0.113.133:443")
	conn1, local1, clientSeq1, serverSeq1 := dialOutboundTestTCP(t, f, localIP, remoteB1)
	if local1.Port() != 47010 {
		t.Fatalf("expanded DialTCP port = %d, want 47010", local1.Port())
	}
	tcpKey := flowSelector{protocol: uint8(header.TCPProtocolNumber), address: local1}
	res.access.Lock()
	expandCalls := res.expandCalls
	reserves1 := res.reserves[tcpKey]
	active1 := res.active[tcpKey]
	releases1 := res.releases[tcpKey]
	res.access.Unlock()
	if expandCalls != 1 || reserves1 != 1 || active1 != 1 || releases1 != 0 {
		t.Fatalf("after first TCP dial: expand=%d reserves=%d active=%d releases=%d", expandCalls, reserves1, active1, releases1)
	}

	conn2, local2, _, _ := dialOutboundTestTCP(t, f, localIP, remoteB2)
	if local2 != local1 {
		t.Fatalf("second DialTCP local = %v, want shared %v", local2, local1)
	}
	res.access.Lock()
	reserves2 := res.reserves[tcpKey]
	releases2 := res.releases[tcpKey]
	res.access.Unlock()
	if reserves2 != 1 || releases2 != 0 {
		t.Fatalf("shared TCP port should reserve outer selector once: reserves=%d releases=%d", reserves2, releases2)
	}

	// Closing conn1 via RST removes conn1 from directory immediately, but outer reservation must
	// stay held until conn2 (the last connection on local1) closes or the stack closes.
	f.inject(buildTestTCP(remoteB1, local1, serverSeq1, clientSeq1, header.TCPFlagRst|header.TCPFlagAck, 65535, nil, 30))
	f.syncBarrier(false)
	_ = conn1.Close()
	f.syncBarrier(false)
	f.stack.directory.access.RLock()
	remainingFlows := len(f.stack.directory.flows)
	f.stack.directory.access.RUnlock()
	if remainingFlows != 1 {
		t.Fatalf("expected 1 remaining TCP flow after conn1 RST+Close, got %d", remainingFlows)
	}
	res.access.Lock()
	activeWhileConn2Alive := res.active[tcpKey]
	releasesWhileConn2Alive := res.releases[tcpKey]
	res.access.Unlock()
	if activeWhileConn2Alive != 1 || releasesWhileConn2Alive != 0 {
		t.Fatalf("shared TCP selector released while conn2 still live: active=%d releases=%d", activeWhileConn2Alive, releasesWhileConn2Alive)
	}

	// 3. UDP socket reserves exact port 47001, authorizes remoteA, releases exact port 47001 on
	// Close (checked per-selector so syncBarrier's port 65001 cannot pollute counts), and reuse
	// does not inherit remoteA.
	udpLocal := netip.AddrPortFrom(localIP, 47001)
	udpKey := flowSelector{protocol: uint8(header.UDPProtocolNumber), address: udpLocal}
	sock1, err := f.stack.ListenUDP(udpLocal)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	if _, err := sock1.WriteToUDPAddrPort([]byte("hello-a"), remoteA); err != nil {
		t.Fatalf("WriteToUDPAddrPort: %v", err)
	}
	if !f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), udpLocal, remoteA) {
		t.Fatal("expected remoteA to be authorized on sock1")
	}
	if err := sock1.Close(); err != nil {
		t.Fatalf("sock1.Close: %v", err)
	}
	f.syncBarrier(false)

	res.access.Lock()
	udpReserves1 := res.reserves[udpKey]
	udpReleases1 := res.releases[udpKey]
	udpActive1 := res.active[udpKey]
	doubleFreeAfterUDP := res.doubleFree
	res.access.Unlock()
	if udpReserves1 != 1 || udpReleases1 != 1 || udpActive1 != 0 || doubleFreeAfterUDP != 0 {
		t.Fatalf("UDP 47001 reservation mismatch: reserves=%d releases=%d active=%d doubleFree=%d",
			udpReserves1, udpReleases1, udpActive1, doubleFreeAfterUDP)
	}

	sock2, err := f.stack.ListenUDP(udpLocal)
	if err != nil {
		t.Fatalf("reused ListenUDP: %v", err)
	}
	if f.stack.HasEndpoint(uint8(header.UDPProtocolNumber), udpLocal, remoteA) {
		t.Fatal("reused UDP port unexpectedly inherited prior remoteA authorization")
	}

	// 4. Closing stack releases both remaining live TCP (conn2) and UDP (sock2) selectors cleanly.
	if err := f.stack.Close(); err != nil {
		t.Fatalf("stack.Close: %v", err)
	}
	_ = conn2.Close()
	_ = sock2.Close()
	res.access.Lock()
	finalTCPReleases := res.releases[tcpKey]
	finalTCPActive := res.active[tcpKey]
	finalUDPReleases := res.releases[udpKey]
	finalUDPActive := res.active[udpKey]
	finalDoubleFree := res.doubleFree
	res.access.Unlock()
	if finalTCPReleases != 1 || finalTCPActive != 0 || finalUDPReleases != 2 || finalUDPActive != 0 || finalDoubleFree != 0 {
		t.Fatalf("post-stack-close reservation mismatch: tcp(rel=%d,act=%d) udp(rel=%d,act=%d) doubleFree=%d",
			finalTCPReleases, finalTCPActive, finalUDPReleases, finalUDPActive, finalDoubleFree)
	}
}

func TestGoOutboundOnlyEngineCloseReleasesPendingUDPSend(t *testing.T) {
	t.Parallel()
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	t.Cleanup(func() { _ = device.Close() })

	stack, err := NewGo(StackOptions{
		Context: t.Context(),
		Tun:     device,
		TunOptions: Options{
			MTU:          1500,
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/24")},
		},
		Logger:       logger.NOP(),
		UDPTimeout:   time.Minute,
		OutboundOnly: true,
	})
	if err != nil {
		t.Fatalf("NewGo: %v", err)
	}
	var hookIO *interceptPlatformIO
	origFactory := stack.queueFactory
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		queues, err := origFactory(current)
		if err != nil {
			return nil, err
		}
		hookIO = &interceptPlatformIO{goPlatformIO: queues[0]}
		return []goPlatformIO{hookIO}, nil
	}
	if err := stack.Start(); err != nil {
		t.Fatalf("stack.Start: %v", err)
	}

	local := netip.MustParseAddrPort("198.18.0.1:47100")
	sock, err := stack.ListenUDP(local)
	if err != nil {
		_ = stack.Close()
		t.Fatalf("ListenUDP: %v", err)
	}
	if sock.canDirectAuthorize() {
		_ = stack.Close()
		t.Fatal("expected interceptPlatformIO to use owner-engine goMessageUDPSend path")
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var writeCalls atomic.Int32
	hookIO.setDatagramHook(func(pkt []byte, meta ForwardFrameMeta, next func([]byte, ForwardFrameMeta) error) error {
		if writeCalls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return next(pkt, meta)
	})

	// First send enters hookIO on the owner engine goroutine and blocks it while drainControlQueue is active.
	remote1 := netip.MustParseAddrPort("203.0.113.140:53")
	remote2 := netip.MustParseAddrPort("203.0.113.141:53")
	write1Done := make(chan error, 1)
	go func() {
		_, wErr := sock.WriteToUDPAddrPort([]byte("first"), remote1)
		write1Done <- wErr
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		_ = stack.Close()
		t.Fatal("timed out waiting for first write to enter engine hook")
	}

	// Enqueue a second goMessageUDPSend onto the blocked owner engine's control stack
	// and capture the exact pending request + managed buffer before closing.
	write2Done := make(chan error, 1)
	go func() {
		_, wErr := sock.WriteToUDPAddrPort([]byte("second"), remote2)
		write2Done <- wErr
	}()
	deadline := time.Now().Add(2 * time.Second)
	var pendingMsg *goMessage
	for {
		pendingMsg = sock.engine.controlStack.head.Load()
		if pendingMsg != nil {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			_ = stack.Close()
			t.Fatal("timed out waiting for second goMessageUDPSend to queue on engine controlStack")
		}
		time.Sleep(time.Millisecond)
	}
	if pendingMsg.kind != goMessageUDPSend || pendingMsg.udpSend == nil || pendingMsg.udpSend.remote != remote2 {
		close(release)
		_ = stack.Close()
		t.Fatalf("unexpected queued control message: kind=%v udpSend=%v", pendingMsg.kind, pendingMsg.udpSend)
	}
	pendingReq := pendingMsg.udpSend
	pendingPkt := pendingReq.packet
	if pendingPkt == nil || pendingPkt.RawCap() == 0 {
		close(release)
		_ = stack.Close()
		t.Fatal("expected non-released managed packet buffer on pending goUDPSendRequest")
	}

	// Start stack.Close() so e.stack.closed becomes true before releasing the engine from write1,
	// forcing e.exit() -> e.releaseControlQueue() -> e.releasePending(goMessageUDPSend).
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- stack.Close()
	}()
	deadline = time.Now().Add(2 * time.Second)
	for !stack.closed.Load() {
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("timed out waiting for stack.closed")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)

	select {
	case closeErr := <-closeDone:
		if closeErr != nil {
			t.Fatalf("stack.Close: %v", closeErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stack.Close timed out")
	}
	select {
	case <-write1Done:
	case <-time.After(2 * time.Second):
		t.Fatal("first WriteToUDPAddrPort did not return")
	}
	select {
	case write2Err := <-write2Done:
		if !errors.Is(write2Err, net.ErrClosed) {
			t.Fatalf("pending goMessageUDPSend returned %v, want net.ErrClosed", write2Err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending WriteToUDPAddrPort did not return on stack.Close")
	}
	// Directly verify releasePending() ran releaseUDPSend() on the captured request:
	// req.done must be closed, req.err set to net.ErrClosed, and the managed buffer released.
	select {
	case <-pendingReq.done:
	default:
		t.Fatal("pending goUDPSendRequest.done was not closed by engine.releasePending")
	}
	if !errors.Is(pendingReq.err, net.ErrClosed) {
		t.Fatalf("pending goUDPSendRequest.err = %v, want net.ErrClosed", pendingReq.err)
	}
	if gotCap := pendingPkt.RawCap(); gotCap != 0 {
		t.Fatalf("pending goUDPSendRequest packet buffer was not released (RawCap=%d, want 0)", gotCap)
	}
	if calls := writeCalls.Load(); calls != 1 {
		t.Fatalf("writeDatagram called %d times, want 1 (pending second send must be released, not transmitted)", calls)
	}
	sock.access.Lock()
	_, authorized := sock.remotes.entries[remote2]
	sock.access.Unlock()
	if authorized {
		t.Fatal("remote2 must not be present in socket.remotes after engine close releases pending send")
	}
}

func BenchmarkGoUDPTransmit(b *testing.B) {
	for _, outboundOnly := range []bool{false, true} {
		name := "ordinary"
		if outboundOnly {
			name = "outbound_only"
		}
		b.Run(name, func(b *testing.B) {
			var delivered atomic.Int64
			device := NewMemoryTun(MemoryTunOptions{
				MTU: 1500,
				Outbound: func(packets []*buf.Buffer) {
					delivered.Add(int64(len(packets)))
					buf.ReleaseMulti(packets)
				},
			})
			defer device.Close()
			stack, err := NewGo(StackOptions{
				Context:      b.Context(),
				Tun:          device,
				TunOptions:   Options{MTU: 1500},
				Logger:       logger.NOP(),
				UDPTimeout:   time.Minute,
				OutboundOnly: outboundOnly,
			})
			if err != nil {
				b.Fatal(err)
			}
			if err := stack.Start(); err != nil {
				b.Fatal(err)
			}
			defer stack.Close()

			sock, err := stack.ListenUDP(netip.MustParseAddrPort("198.18.0.1:46000"))
			if err != nil {
				b.Fatal(err)
			}
			defer sock.Close()
			remote := netip.MustParseAddrPort("203.0.113.1:53")
			payload := make([]byte, 64)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := sock.WriteToUDPAddrPort(payload, remote); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(delivered.Load())/float64(b.N), "delivered/op")
		})
	}
}
