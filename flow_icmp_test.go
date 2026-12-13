package tun

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

type icmpDirectionTestPort struct {
	inet4      netip.Addr
	inet6      netip.Addr
	returnPath Return
	written    [][]byte
}

func (p *icmpDirectionTestPort) PortAddresses() (netip.Addr, netip.Addr) {
	return p.inet4, p.inet6
}

func (p *icmpDirectionTestPort) PortMTU() uint32 {
	return 1500
}

func (p *icmpDirectionTestPort) AttachReturn(returnPath Return) error {
	p.returnPath = returnPath
	return nil
}

func (p *icmpDirectionTestPort) DetachReturn(returnPath Return) error {
	if p.returnPath == returnPath {
		p.returnPath = nil
	}
	return nil
}

func (p *icmpDirectionTestPort) WritePackets(packets [][]byte) error {
	for _, packet := range packets {
		p.written = append(p.written, append([]byte(nil), packet...))
	}
	return nil
}

type icmpDirectionTestTracker struct {
	forwardCount atomic.Int64
	reverseCount atomic.Int64
}

func (*icmpDirectionTestTracker) AttachFlow(FlowHandle)     {}
func (t *icmpDirectionTestTracker) CountForward(n int)      { t.forwardCount.Add(int64(n)) }
func (t *icmpDirectionTestTracker) CountReverse(n int)      { t.reverseCount.Add(int64(n)) }
func (*icmpDirectionTestTracker) FlowEstablished()          {}
func (*icmpDirectionTestTracker) CloseFlow(FlowCloseReason) {}

type icmpDirectionTestHandler struct {
	Handler
	port        Port
	destination netip.AddrPort
	judged      atomic.Int32
	tracker     *icmpDirectionTestTracker
}

func (h *icmpDirectionTestHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	h.judged.Add(1)
	verdict := FlowVerdict{Action: ActionFlow, Port: h.port, Destination: h.destination}
	if h.tracker != nil {
		verdict.NewTracker = func() FlowTracker { return h.tracker }
	}
	return verdict
}

func dispatchAndFlushICMP(t *testing.T, stage *ForwardStage, packet []byte, expectJudge bool) bool {
	t.Helper()
	handled := stage.Dispatch(packet)
	if expectJudge {
		require.True(t, handled)
		require.Eventually(t, func() bool {
			stage.access.Lock()
			defer stage.access.Unlock()
			return len(stage.judged) > 0
		}, time.Second, time.Millisecond)
		stage.ResumeJudged(func([]byte, ForwardFrameMeta) {})
	}
	stage.Flush()
	return handled
}

func buildICMPv4ErrorPacket(source netip.Addr, destination netip.Addr, icmpType header.ICMPv4Type, code header.ICMPv4Code, embedded []byte) []byte {
	packet := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(embedded))
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     source,
		DstAddr:     destination,
		TTL:         64,
	})
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	icmpHdr.SetType(icmpType)
	icmpHdr.SetCode(code)
	copy(icmpHdr[header.ICMPv4MinimumSize:], embedded)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	return packet
}

func buildICMPv6ErrorPacket(source netip.Addr, destination netip.Addr, icmpType header.ICMPv6Type, code header.ICMPv6Code, mtu uint32, embedded []byte) []byte {
	packet := make([]byte, header.IPv6MinimumSize+header.ICMPv6ErrorHeaderSize+len(embedded))
	ipHdr := header.IPv6(packet)
	ipHdr.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.ICMPv6ErrorHeaderSize + len(embedded)),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           source,
		DstAddr:           destination,
	})
	icmpHdr := header.ICMPv6(ipHdr.Payload())
	icmpHdr.SetType(icmpType)
	icmpHdr.SetCode(code)
	if icmpType == header.ICMPv6PacketTooBig {
		icmpHdr.SetMTU(mtu)
	}
	copy(icmpHdr[header.ICMPv6ErrorHeaderSize:], embedded)
	icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmpHdr,
		Src:    source.AsSlice(),
		Dst:    destination.AsSlice(),
	}))
	return packet
}

func buildFragmentedICMPv6PacketsWithType(source netip.Addr, destination netip.Addr, icmpType header.ICMPv6Type, id uint32, payload []byte) [][]byte {
	full := make([]byte, header.ICMPv6MinimumSize+len(payload))
	icmpHdr := header.ICMPv6(full)
	icmpHdr.SetType(icmpType)
	icmpHdr.SetIdent(1)
	icmpHdr.SetSequence(1)
	copy(full[header.ICMPv6MinimumSize:], payload)
	icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmpHdr,
		Src:    source.AsSlice(),
		Dst:    destination.AsSlice(),
	}))

	split := 16
	buildFrag := func(offset uint16, more bool, chunk []byte) []byte {
		packet := make([]byte, header.IPv6MinimumSize+header.IPv6FragmentHeaderSize+len(chunk))
		ipHdr := header.IPv6(packet)
		ipHdr.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(header.IPv6FragmentHeaderSize + len(chunk)),
			TransportProtocol: header.IPv6FragmentHeader,
			HopLimit:          64,
			SrcAddr:           source,
			DstAddr:           destination,
		})
		fragHdr := ipHdr.Payload()
		fragHdr[0] = uint8(header.ICMPv6ProtocolNumber)
		fragHdr[1] = 0
		offsetFlags := offset &^ 0x7
		if more {
			offsetFlags |= 1
		}
		binary.BigEndian.PutUint16(fragHdr[2:4], offsetFlags)
		binary.BigEndian.PutUint32(fragHdr[4:8], id)
		copy(fragHdr[header.IPv6FragmentHeaderSize:], chunk)
		return packet
	}
	return [][]byte{
		buildFrag(0, true, full[:split]),
		buildFrag(uint16(split), false, full[split:]),
	}
}

func TestForwardICMPDirectionIPv4AndIPv6(t *testing.T) {
	tests := []struct {
		name      string
		ipv6      bool
		client    netip.Addr
		portAddr  netip.Addr
		remote    netip.Addr
		buildReq  func(src, dst netip.Addr, code uint8, ident, seq uint16) []byte
		buildRep  func(src, dst netip.Addr, code uint8, ident, seq uint16) []byte
		checkType func(t *testing.T, raw []byte, expectReply bool, expectSrc, expectDst netip.Addr, expectIdent uint16)
	}{
		{
			name:     "IPv4",
			ipv6:     false,
			client:   netip.MustParseAddr("172.18.0.1"),
			portAddr: netip.MustParseAddr("172.16.3.2"),
			remote:   netip.MustParseAddr("172.16.3.1"),
			buildReq: func(src, dst netip.Addr, code uint8, ident, seq uint16) []byte {
				return buildICMPv4PacketWithType(src, dst, header.ICMPv4Echo, header.ICMPv4Code(code), ident, seq)
			},
			buildRep: func(src, dst netip.Addr, code uint8, ident, seq uint16) []byte {
				return buildICMPv4PacketWithType(src, dst, header.ICMPv4EchoReply, header.ICMPv4Code(code), ident, seq)
			},
			checkType: func(t *testing.T, raw []byte, expectReply bool, expectSrc, expectDst netip.Addr, expectIdent uint16) {
				ipHdr := header.IPv4(raw)
				icmpHdr := header.ICMPv4(ipHdr.Payload())
				require.Equal(t, expectSrc, ipHdr.SourceAddr())
				require.Equal(t, expectDst, ipHdr.DestinationAddr())
				if expectReply {
					require.Equal(t, header.ICMPv4EchoReply, icmpHdr.Type())
				} else {
					require.Equal(t, header.ICMPv4Echo, icmpHdr.Type())
				}
				require.Equal(t, expectIdent, icmpHdr.Ident())
				require.True(t, ipHdr.IsChecksumValid())
				require.Equal(t, header.ICMPv4Checksum(icmpHdr, 0), icmpHdr.Checksum())
			},
		},
		{
			name:     "IPv6",
			ipv6:     true,
			client:   netip.MustParseAddr("fdfe:dcba:9876::1"),
			portAddr: netip.MustParseAddr("fd45:daa::2"),
			remote:   netip.MustParseAddr("fd45:daa::1"),
			buildReq: func(src, dst netip.Addr, code uint8, ident, seq uint16) []byte {
				return buildICMPv6PacketWithType(src, dst, header.ICMPv6EchoRequest, header.ICMPv6Code(code), ident, seq)
			},
			buildRep: func(src, dst netip.Addr, code uint8, ident, seq uint16) []byte {
				return buildICMPv6PacketWithType(src, dst, header.ICMPv6EchoReply, header.ICMPv6Code(code), ident, seq)
			},
			checkType: func(t *testing.T, raw []byte, expectReply bool, expectSrc, expectDst netip.Addr, expectIdent uint16) {
				ipHdr := header.IPv6(raw)
				icmpHdr := header.ICMPv6(ipHdr.Payload())
				require.Equal(t, expectSrc, ipHdr.SourceAddr())
				require.Equal(t, expectDst, ipHdr.DestinationAddr())
				if expectReply {
					require.Equal(t, header.ICMPv6EchoReply, icmpHdr.Type())
				} else {
					require.Equal(t, header.ICMPv6EchoRequest, icmpHdr.Type())
				}
				require.Equal(t, expectIdent, icmpHdr.Ident())
				require.Equal(t, header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
					Header: icmpHdr,
					Src:    expectSrc.AsSlice(),
					Dst:    expectDst.AsSlice(),
				}), icmpHdr.Checksum())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port := &icmpDirectionTestPort{inet4: tc.portAddr, inet6: tc.portAddr}
			tracker := &icmpDirectionTestTracker{}
			handler := &icmpDirectionTestHandler{port: port, tracker: tracker}
			writeback := &returnCaptureWriteback{}
			dispatcher := NewForwardDispatcher(handler, writeback, logger.NOP(), 0, UDPNatOptions{}, time.Minute)
			defer dispatcher.Close()
			stage := dispatcher.NewStage(writeback, func() {})

			// Echo Reply arriving first on forward path must not create a flow or invoke JudgeFlow.
			require.False(t, dispatchAndFlushICMP(t, stage, tc.buildRep(tc.client, tc.remote, 0, 42, 1), false))
			require.Zero(t, handler.judged.Load())
			require.Empty(t, port.written)

			// Non-zero ICMP Code on Echo Request must not create a flow.
			require.False(t, dispatchAndFlushICMP(t, stage, tc.buildReq(tc.client, tc.remote, 1, 42, 1), false))
			require.Zero(t, handler.judged.Load())
			require.Empty(t, port.written)

			// Legitimate Echo Request creates forward flow.
			req1 := tc.buildReq(tc.client, tc.remote, 0, 42, 1)
			require.True(t, dispatchAndFlushICMP(t, stage, req1, true))
			require.Equal(t, int32(1), handler.judged.Load())
			require.Len(t, port.written, 1)
			tc.checkType(t, port.written[0], false, tc.portAddr, tc.remote, 42)
			require.Equal(t, int64(len(req1)), tracker.forwardCount.Load())

			// Echo Reply with the exact same forward flowKey must NOT hit the existing forward flow.
			require.False(t, dispatchAndFlushICMP(t, stage, tc.buildRep(tc.client, tc.remote, 0, 42, 1), false))
			require.Len(t, port.written, 1)
			require.Equal(t, int64(len(req1)), tracker.forwardCount.Load())

			// Subsequent Echo Request hits the existing forward flow without re-judging.
			req2 := tc.buildReq(tc.client, tc.remote, 0, 42, 2)
			require.True(t, dispatchAndFlushICMP(t, stage, req2, false))
			require.Equal(t, int32(1), handler.judged.Load())
			require.Len(t, port.written, 2)

			// Echo Request on the reverse path with identical identifier must NOT match reverse NAT.
			revReq := tc.buildReq(tc.remote, tc.portAddr, 0, 42, 1)
			revReqOrig := append([]byte(nil), revReq...)
			unconsumed := port.returnPath.ReturnPackets([][]byte{revReq})
			require.Len(t, unconsumed, 1)
			require.Equal(t, revReqOrig, unconsumed[0])
			require.Empty(t, writeback.packets)
			require.Zero(t, tracker.reverseCount.Load())

			// Non-zero Code Echo Reply on reverse path must NOT match reverse NAT.
			badCodeRep := tc.buildRep(tc.remote, tc.portAddr, 1, 42, 1)
			unconsumed = port.returnPath.ReturnPackets([][]byte{badCodeRep})
			require.Len(t, unconsumed, 1)
			require.Empty(t, writeback.packets)

			// Mixed batch: Echo Request stays unconsumed while Echo Reply is consumed and rewritten.
			revReq2 := tc.buildReq(tc.remote, tc.portAddr, 0, 42, 2)
			revRep := tc.buildRep(tc.remote, tc.portAddr, 0, 42, 2)
			unconsumed = port.returnPath.ReturnPackets([][]byte{revReq2, revRep})
			require.Len(t, unconsumed, 1)
			require.Len(t, writeback.packets, 1)
			tc.checkType(t, writeback.packets[0], true, tc.remote, tc.client, 42)
			require.Equal(t, int64(len(revRep)), tracker.reverseCount.Load())
		})

		t.Run(tc.name+"/SelfHairpinDoesNotLoop", func(t *testing.T) {
			port := &icmpDirectionTestPort{inet4: tc.portAddr, inet6: tc.portAddr}
			tracker := &icmpDirectionTestTracker{}
			handler := &icmpDirectionTestHandler{port: port, tracker: tracker}
			writeback := &returnCaptureWriteback{}
			dispatcher := NewForwardDispatcher(handler, writeback, logger.NOP(), 0, UDPNatOptions{}, time.Minute)
			defer dispatcher.Close()
			stage := dispatcher.NewStage(writeback, func() {})

			// Client pings portAddr directly: SNAT rewrites src == dst == portAddr.
			req := tc.buildReq(tc.client, tc.portAddr, 0, 77, 1)
			require.True(t, dispatchAndFlushICMP(t, stage, req, true))
			require.Len(t, port.written, 1)
			tc.checkType(t, port.written[0], false, tc.portAddr, tc.portAddr, 77)

			// A hairpinned Echo Request (src == dst == portAddr) must NOT match reverse NAT.
			hairpinReq := append([]byte(nil), port.written[0]...)
			unconsumed := port.returnPath.ReturnPackets([][]byte{hairpinReq})
			require.Len(t, unconsumed, 1)
			require.Empty(t, writeback.packets)
			require.Zero(t, tracker.reverseCount.Load())

			// A kernel Echo Reply on forward path must NOT hit the forward flow either.
			require.False(t, dispatchAndFlushICMP(t, stage, tc.buildRep(tc.client, tc.portAddr, 0, 77, 1), false))
			require.Len(t, port.written, 1)

			// Only an actual Echo Reply matches reverse NAT.
			rep := tc.buildRep(tc.portAddr, tc.portAddr, 0, 77, 1)
			unconsumed = port.returnPath.ReturnPackets([][]byte{rep})
			require.Empty(t, unconsumed)
			require.Len(t, writeback.packets, 1)
			tc.checkType(t, writeback.packets[0], true, tc.portAddr, tc.client, 77)
		})
	}
}

func TestForwardICMPErrorEmbeddedDirection(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		client := netip.MustParseAddr("172.18.0.1")
		portAddr := netip.MustParseAddr("172.16.3.2")
		remote := netip.MustParseAddr("172.16.3.1")
		routerAddr := netip.MustParseAddr("172.16.3.254")

		port := &icmpDirectionTestPort{inet4: portAddr}
		handler := &icmpDirectionTestHandler{port: port}
		writeback := &returnCaptureWriteback{}
		dispatcher := NewForwardDispatcher(handler, writeback, logger.NOP(), 0, UDPNatOptions{}, time.Minute)
		defer dispatcher.Close()
		stage := dispatcher.NewStage(writeback, func() {})

		require.True(t, dispatchAndFlushICMP(t, stage, buildICMPv4PacketWithType(client, remote, header.ICMPv4Echo, 0, 99, 1), true))
		require.Len(t, port.written, 1)

		// ICMP Error embedding an Echo Reply must NOT match the forward Echo Request flow.
		embeddedReply := buildICMPv4PacketWithType(portAddr, remote, header.ICMPv4EchoReply, 0, 99, 1)
		errFromReply := buildICMPv4ErrorPacket(routerAddr, portAddr, header.ICMPv4TimeExceeded, 0, embeddedReply)
		unconsumed := port.returnPath.ReturnPackets([][]byte{errFromReply})
		require.Len(t, unconsumed, 1)
		require.Empty(t, writeback.packets)

		// ICMP Error embedding the legitimate Echo Request MUST match and rewrite headers.
		errFromReq := buildICMPv4ErrorPacket(routerAddr, portAddr, header.ICMPv4TimeExceeded, 0, port.written[0])
		unconsumed = port.returnPath.ReturnPackets([][]byte{errFromReq})
		require.Empty(t, unconsumed)
		require.Len(t, writeback.packets, 1)
		outerIP := header.IPv4(writeback.packets[0])
		require.Equal(t, routerAddr, outerIP.SourceAddr())
		require.Equal(t, client, outerIP.DestinationAddr())
		require.True(t, outerIP.IsChecksumValid())
		outerICMP := header.ICMPv4(outerIP.Payload())
		innerIP := header.IPv4(outerICMP[header.ICMPv4MinimumSize:])
		require.Equal(t, client, innerIP.SourceAddr())
		require.Equal(t, remote, innerIP.DestinationAddr())
	})

	t.Run("IPv6", func(t *testing.T) {
		client := netip.MustParseAddr("fdfe:dcba:9876::1")
		portAddr := netip.MustParseAddr("fd45:daa::2")
		remote := netip.MustParseAddr("fd45:daa::1")
		routerAddr := netip.MustParseAddr("fd45:daa::ffff")

		port := &icmpDirectionTestPort{inet6: portAddr}
		handler := &icmpDirectionTestHandler{port: port}
		writeback := &returnCaptureWriteback{}
		dispatcher := NewForwardDispatcher(handler, writeback, logger.NOP(), 0, UDPNatOptions{}, time.Minute)
		defer dispatcher.Close()
		stage := dispatcher.NewStage(writeback, func() {})

		require.True(t, dispatchAndFlushICMP(t, stage, buildICMPv6PacketWithType(client, remote, header.ICMPv6EchoRequest, 0, 105, 1), true))
		require.Len(t, port.written, 1)

		// ICMPv6 Error embedding an Echo Reply must NOT match.
		embeddedReply := buildICMPv6PacketWithType(portAddr, remote, header.ICMPv6EchoReply, 0, 105, 1)
		errFromReply := buildICMPv6ErrorPacket(routerAddr, portAddr, header.ICMPv6PacketTooBig, 0, 1280, embeddedReply)
		unconsumed := port.returnPath.ReturnPackets([][]byte{errFromReply})
		require.Len(t, unconsumed, 1)
		require.Empty(t, writeback.packets)

		// ICMPv6 Packet Too Big embedding the Echo Request MUST match.
		errFromReq := buildICMPv6ErrorPacket(routerAddr, portAddr, header.ICMPv6PacketTooBig, 0, 1280, port.written[0])
		unconsumed = port.returnPath.ReturnPackets([][]byte{errFromReq})
		require.Empty(t, unconsumed)
		require.Len(t, writeback.packets, 1)
		outerIP := header.IPv6(writeback.packets[0])
		require.Equal(t, routerAddr, outerIP.SourceAddr())
		require.Equal(t, client, outerIP.DestinationAddr())
		outerICMP := header.ICMPv6(outerIP.Payload())
		require.Equal(t, uint32(1280), outerICMP.MTU())
		innerIP := header.IPv6(outerICMP[header.ICMPv6ErrorHeaderSize:])
		require.Equal(t, client, innerIP.SourceAddr())
		require.Equal(t, remote, innerIP.DestinationAddr())
	})
}

func buildAtomicFragmentedICMPv6Packet(source netip.Addr, destination netip.Addr, icmpType header.ICMPv6Type, id uint32, ident uint16, payload []byte) []byte {
	full := make([]byte, header.ICMPv6MinimumSize+len(payload))
	icmpHdr := header.ICMPv6(full)
	icmpHdr.SetType(icmpType)
	icmpHdr.SetIdent(ident)
	icmpHdr.SetSequence(1)
	copy(full[header.ICMPv6MinimumSize:], payload)
	icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmpHdr,
		Src:    source.AsSlice(),
		Dst:    destination.AsSlice(),
	}))
	packet := make([]byte, header.IPv6MinimumSize+header.IPv6FragmentHeaderSize+len(full))
	ipHdr := header.IPv6(packet)
	ipHdr.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.IPv6FragmentHeaderSize + len(full)),
		TransportProtocol: header.IPv6FragmentHeader,
		HopLimit:          64,
		SrcAddr:           source,
		DstAddr:           destination,
	})
	fragHdr := ipHdr.Payload()
	fragHdr[0] = uint8(header.ICMPv6ProtocolNumber)
	fragHdr[1] = 0
	binary.BigEndian.PutUint16(fragHdr[2:4], 0) // offset=0, more=false
	binary.BigEndian.PutUint32(fragHdr[4:8], id)
	copy(fragHdr[header.IPv6FragmentHeaderSize:], full)
	return packet
}

func assertReassembledICMPChecksum(t *testing.T, ipv6 bool, frags [][]byte, expectSrc, expectDst netip.Addr, expectReply bool, expectPayload []byte) {
	t.Helper()
	var full []byte
	for _, frag := range frags {
		if ipv6 {
			ipHdr := header.IPv6(frag)
			require.Equal(t, expectSrc, ipHdr.SourceAddr())
			require.Equal(t, expectDst, ipHdr.DestinationAddr())
			fragHdr := header.IPv6Fragment(ipHdr.Payload())
			full = append(full, fragHdr.Payload()...)
		} else {
			ipHdr := header.IPv4(frag)
			require.Equal(t, expectSrc, ipHdr.SourceAddr())
			require.Equal(t, expectDst, ipHdr.DestinationAddr())
			require.True(t, ipHdr.IsChecksumValid())
			full = append(full, ipHdr.Payload()...)
		}
	}
	if ipv6 {
		icmpHdr := header.ICMPv6(full)
		if expectReply {
			require.Equal(t, header.ICMPv6EchoReply, icmpHdr.Type())
		} else {
			require.Equal(t, header.ICMPv6EchoRequest, icmpHdr.Type())
		}
		require.Equal(t, expectPayload, icmpHdr.Payload())
		require.Equal(t, header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
			Header: icmpHdr,
			Src:    expectSrc.AsSlice(),
			Dst:    expectDst.AsSlice(),
		}), icmpHdr.Checksum())
	} else {
		icmpHdr := header.ICMPv4(full)
		if expectReply {
			require.Equal(t, header.ICMPv4EchoReply, icmpHdr.Type())
		} else {
			require.Equal(t, header.ICMPv4Echo, icmpHdr.Type())
		}
		require.Equal(t, expectPayload, icmpHdr.Payload())
		require.Equal(t, header.ICMPv4Checksum(icmpHdr, 0), icmpHdr.Checksum())
	}
}

func TestForwardICMPFragmentDirection(t *testing.T) {
	payload := []byte("fragmented-icmp-direction-payload-data")
	for _, ipv6 := range []bool{false, true} {
		name := "IPv4"
		client := netip.MustParseAddr("172.18.0.1")
		portAddr := netip.MustParseAddr("172.16.3.2")
		remote := netip.MustParseAddr("172.16.3.1")
		if ipv6 {
			name = "IPv6"
			client = netip.MustParseAddr("fdfe:dcba:9876::1")
			portAddr = netip.MustParseAddr("fd45:daa::2")
			remote = netip.MustParseAddr("fd45:daa::1")
		}
		t.Run(name, func(t *testing.T) {
			port := &icmpDirectionTestPort{inet4: portAddr, inet6: portAddr}
			handler := &icmpDirectionTestHandler{port: port}
			writeback := &returnCaptureWriteback{}
			dispatcher := NewForwardDispatcher(handler, writeback, logger.NOP(), 0, UDPNatOptions{}, time.Minute)
			defer dispatcher.Close()
			stage := dispatcher.NewStage(writeback, func() {})

			buildFrags := func(src, dst netip.Addr, isReply bool, id uint32) [][]byte {
				if ipv6 {
					icmpType := header.ICMPv6EchoRequest
					if isReply {
						icmpType = header.ICMPv6EchoReply
					}
					return buildFragmentedICMPv6PacketsWithType(src, dst, icmpType, id, payload)
				}
				icmpType := header.ICMPv4Echo
				if isReply {
					icmpType = header.ICMPv4EchoReply
				}
				return buildFragmentedICMPv4PacketsWithType(src, dst, icmpType, uint16(id), payload)
			}

			// 1. Forward fragmented Echo Request -> verify reassembled NAT checksums.
			reqFrags := buildFrags(client, remote, false, 0x10)
			require.True(t, stage.Dispatch(reqFrags[0]))
			require.True(t, stage.Dispatch(reqFrags[1]))
			require.Eventually(t, func() bool {
				stage.access.Lock()
				defer stage.access.Unlock()
				return len(stage.judged) > 0
			}, time.Second, time.Millisecond)
			stage.ResumeJudged(func([]byte, ForwardFrameMeta) {})
			stage.Flush()
			require.Len(t, port.written, 2)
			assertReassembledICMPChecksum(t, ipv6, port.written, portAddr, remote, false, payload)

			// 2. Active forward fragment association invalidated by same-ID Echo Reply first fragment.
			reqIncomplete := buildFrags(client, remote, false, 0x20)
			repSameID := buildFrags(client, remote, true, 0x20)
			require.True(t, stage.Dispatch(reqIncomplete[0]))
			stage.Flush()
			require.Len(t, port.written, 3)
			if ipv6 {
				// Atomic Echo Reply with same fragment ID must NOT invalidate active fragment entry.
				atomicRep := buildAtomicFragmentedICMPv6Packet(client, remote, header.ICMPv6EchoReply, 0x20, 1, payload)
				require.False(t, stage.Dispatch(atomicRep))
				stage.Flush()
			}
			// Now real fragmented Echo Reply with same ID clears the stale association.
			require.False(t, stage.Dispatch(repSameID[0]))
			require.False(t, stage.Dispatch(repSameID[1]))
			stage.Flush()
			require.Len(t, port.written, 3)

			// 3. Reverse fragmented Echo Reply -> verify reassembled NAT checksums, and same-ID Echo Request invalidates stale reverse entry.
			repRevIncomplete := buildFrags(remote, portAddr, true, 0x30)
			reqRevSameID := buildFrags(remote, portAddr, false, 0x30)
			unconsumed := port.returnPath.ReturnPackets(repRevIncomplete[:1])
			require.Empty(t, unconsumed)
			require.Len(t, writeback.packets, 1)
			if ipv6 {
				// Atomic Echo Request on reverse path must NOT invalidate active reverse fragment entry.
				atomicReq := buildAtomicFragmentedICMPv6Packet(remote, portAddr, header.ICMPv6EchoRequest, 0x30, 1, payload)
				unconsumed = port.returnPath.ReturnPackets([][]byte{atomicReq})
				require.Len(t, unconsumed, 1)
			}
			unconsumed = port.returnPath.ReturnPackets(reqRevSameID)
			require.Len(t, unconsumed, 2)
			require.Len(t, writeback.packets, 1)

			repRevFull := buildFrags(remote, portAddr, true, 0x31)
			unconsumed = port.returnPath.ReturnPackets(repRevFull)
			require.Empty(t, unconsumed)
			require.Len(t, writeback.packets, 3)
			assertReassembledICMPChecksum(t, ipv6, writeback.packets[1:3], remote, client, true, payload)
		})

		t.Run(name+"/AsyncPendingFragmentInvalidatedBeforeResume", func(t *testing.T) {
			port := &icmpDirectionTestPort{inet4: portAddr, inet6: portAddr}
			handler := &icmpDirectionTestHandler{port: port}
			writeback := &returnCaptureWriteback{}
			dispatcher := NewForwardDispatcher(handler, writeback, logger.NOP(), 0, UDPNatOptions{}, time.Minute)
			defer dispatcher.Close()
			stage := dispatcher.NewStage(writeback, func() {})

			var reqFrags, repSameID [][]byte
			if ipv6 {
				reqFrags = buildFragmentedICMPv6PacketsWithType(client, remote, header.ICMPv6EchoRequest, 0x44, payload)
				repSameID = buildFragmentedICMPv6PacketsWithType(client, remote, header.ICMPv6EchoReply, 0x44, payload)
			} else {
				reqFrags = buildFragmentedICMPv4PacketsWithType(client, remote, header.ICMPv4Echo, 0x44, payload)
				repSameID = buildFragmentedICMPv4PacketsWithType(client, remote, header.ICMPv4EchoReply, 0x44, payload)
			}

			// Step 1: Request first fragment installs pending fragment entry and starts async JudgeFlow.
			require.True(t, stage.Dispatch(reqFrags[0]))
			require.Eventually(t, func() bool {
				stage.access.Lock()
				defer stage.access.Unlock()
				return len(stage.judged) > 0
			}, time.Second, time.Millisecond)

			// Step 2: Before ResumeJudged runs, wrong-direction Reply first fragment with same ID invalidates it.
			require.False(t, stage.Dispatch(repSameID[0]))

			// Step 3: ResumeJudged must NOT reactivate the invalidated fragment entry.
			stage.ResumeJudged(func([]byte, ForwardFrameMeta) {})
			stage.Flush()
			require.Len(t, port.written, 1)

			// Step 4: Trailing Reply non-first fragment must NOT be forwarded via the old Request flow.
			require.False(t, stage.Dispatch(repSameID[1]))
			stage.Flush()
			require.Len(t, port.written, 1)
		})
	}
}

type routedHostTestPort struct {
	target  *ForwardDispatcher
	inet4   netip.Addr
	inet6   netip.Addr
	written [][]byte
}

func (*routedHostTestPort) RoutedPort() {}

func (p *routedHostTestPort) PortAddresses() (netip.Addr, netip.Addr) {
	return p.inet4, p.inet6
}

func (*routedHostTestPort) PortMTU() uint32 { return 1500 }

func (p *routedHostTestPort) AttachReturn(returnPath Return) error {
	return p.target.attachReturn(returnPath)
}

func (p *routedHostTestPort) DetachReturn(returnPath Return) error {
	p.target.detachReturn(returnPath)
	return nil
}

func (p *routedHostTestPort) WritePackets(packets [][]byte) error {
	for _, packet := range packets {
		p.written = append(p.written, append([]byte(nil), packet...))
	}
	return nil
}

func TestHostPortRoutedICMPDirection(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		name := "IPv4"
		tunPrefix := netip.MustParsePrefix("172.18.0.1/29")
		endpointAddr := netip.MustParseAddr("172.16.3.2")
		endpointAltAddr := netip.MustParseAddr("172.16.3.3")
		peerAddr := netip.MustParseAddr("172.16.3.1")
		if ipv6 {
			name = "IPv6"
			tunPrefix = netip.MustParsePrefix("fdfe:dcba:9876::1/125")
			endpointAddr = netip.MustParseAddr("fd45:daa::2")
			endpointAltAddr = netip.MustParseAddr("fd45:daa::3")
			peerAddr = netip.MustParseAddr("fd45:daa::1")
		}
		hostAddr := tunPrefix.Addr()

		t.Run(name, func(t *testing.T) {
			tunHandler := &localICMPTestHandler{}
			tunDispatcher := NewForwardDispatcher(tunHandler, nil, logger.NOP(), 0, UDPNatOptions{}, time.Minute)
			defer tunDispatcher.Close()
			hostPort := &routedHostTestPort{target: tunDispatcher, inet4: hostAddr, inet6: hostAddr}

			endpointHandler := &icmpDirectionTestHandler{
				port:        hostPort,
				destination: netip.AddrPortFrom(hostAddr, 0),
			}
			endpointWriteback := &returnCaptureWriteback{}
			endpointDispatcher := NewForwardDispatcher(endpointHandler, endpointWriteback, logger.NOP(), 0, UDPNatOptions{}, time.Minute)
			defer endpointDispatcher.Close()
			endpointStage := endpointDispatcher.NewStage(endpointWriteback, func() {})

			// First occupy Ident 55 with another endpoint local address so the second flow forces selector reallocation.
			var occupyReq, peerReq []byte
			if ipv6 {
				occupyReq = buildICMPv6PacketWithType(peerAddr, endpointAltAddr, header.ICMPv6EchoRequest, 0, 55, 1)
				peerReq = buildICMPv6PacketWithType(peerAddr, endpointAddr, header.ICMPv6EchoRequest, 0, 55, 1)
			} else {
				occupyReq = buildICMPv4PacketWithType(peerAddr, endpointAltAddr, header.ICMPv4Echo, 0, 55, 1)
				peerReq = buildICMPv4PacketWithType(peerAddr, endpointAddr, header.ICMPv4Echo, 0, 55, 1)
			}
			require.True(t, dispatchAndFlushICMP(t, endpointStage, occupyReq, true))
			require.True(t, dispatchAndFlushICMP(t, endpointStage, peerReq, true))
			require.Len(t, hostPort.written, 2)

			var remappedIdent uint16
			if ipv6 {
				ipHdr := header.IPv6(hostPort.written[1])
				icmpHdr := header.ICMPv6(ipHdr.Payload())
				require.Equal(t, peerAddr, ipHdr.SourceAddr())
				require.Equal(t, hostAddr, ipHdr.DestinationAddr())
				remappedIdent = icmpHdr.Ident()
			} else {
				ipHdr := header.IPv4(hostPort.written[1])
				icmpHdr := header.ICMPv4(ipHdr.Payload())
				require.Equal(t, peerAddr, ipHdr.SourceAddr())
				require.Equal(t, hostAddr, ipHdr.DestinationAddr())
				remappedIdent = icmpHdr.Ident()
			}
			require.NotEqual(t, uint16(55), remappedIdent)

			// Set up a Go stack engine on tun-in to exercise ReturnParsed ordering.
			tunOptions := Options{AutoRoute: true}
			if ipv6 {
				tunOptions.Inet6Address = []netip.Prefix{tunPrefix}
			} else {
				tunOptions.Inet4Address = []netip.Prefix{tunPrefix}
			}
			stack, err := NewGo(StackOptions{TunOptions: tunOptions, Handler: tunHandler, Tun: &MemoryTun{}})
			require.NoError(t, err)
			platformIO := &localICMPTestIO{}
			engine := &goEngine{stack: stack, platformIO: platformIO, dispatchStage: tunDispatcher.NewStage(nil, func() {})}
			feedTun := func(raw []byte) {
				buffer := buf.NewSize(32 + len(raw))
				defer buffer.Release()
				buffer.Resize(32, len(raw))
				copy(buffer.Bytes(), raw)
				engine.processFrame(&goFrame{buffer: buffer})
				engine.dispatchStage.Flush()
			}

			// Host replies to peer using remappedIdent: ReturnParsed consumes it and restores source & original Ident 55.
			var hostReply []byte
			if ipv6 {
				hostReply = buildICMPv6PacketWithType(hostAddr, peerAddr, header.ICMPv6EchoReply, 0, remappedIdent, 1)
			} else {
				hostReply = buildICMPv4PacketWithType(hostAddr, peerAddr, header.ICMPv4EchoReply, 0, remappedIdent, 1)
			}
			feedTun(hostReply)
			require.Len(t, endpointWriteback.packets, 1)
			require.Zero(t, tunHandler.judged.Load())
			if ipv6 {
				ipHdr := header.IPv6(endpointWriteback.packets[0])
				icmpHdr := header.ICMPv6(ipHdr.Payload())
				require.Equal(t, endpointAddr, ipHdr.SourceAddr())
				require.Equal(t, peerAddr, ipHdr.DestinationAddr())
				require.Equal(t, header.ICMPv6EchoReply, icmpHdr.Type())
				require.Equal(t, uint16(55), icmpHdr.Ident())
				require.Equal(t, header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
					Header: icmpHdr, Src: endpointAddr.AsSlice(), Dst: peerAddr.AsSlice(),
				}), icmpHdr.Checksum())
			} else {
				ipHdr := header.IPv4(endpointWriteback.packets[0])
				icmpHdr := header.ICMPv4(ipHdr.Payload())
				require.Equal(t, endpointAddr, ipHdr.SourceAddr())
				require.Equal(t, peerAddr, ipHdr.DestinationAddr())
				require.Equal(t, header.ICMPv4EchoReply, icmpHdr.Type())
				require.Equal(t, uint16(55), icmpHdr.Ident())
				require.True(t, ipHdr.IsChecksumValid())
				require.Equal(t, header.ICMPv4Checksum(icmpHdr, 0), icmpHdr.Checksum())
			}

			// An independent host Echo Request using remappedIdent must NOT be stolen by ReturnParsed.
			var hostReq []byte
			if ipv6 {
				hostReq = buildICMPv6PacketWithType(hostAddr, peerAddr, header.ICMPv6EchoRequest, 0, remappedIdent, 2)
			} else {
				hostReq = buildICMPv4PacketWithType(hostAddr, peerAddr, header.ICMPv4Echo, 0, remappedIdent, 2)
			}
			feedTun(hostReq)
			require.Len(t, endpointWriteback.packets, 1)
			require.Eventually(t, func() bool {
				return tunHandler.judged.Load() == 1
			}, time.Second, time.Millisecond)
		})
	}
}

func TestGoAnswerEchoIgnoresMismatchedProtocolFamily(t *testing.T) {
	prefix := netip.MustParsePrefix("fdfe:dcba:9876::1/125")
	stack, err := NewGo(StackOptions{
		TunOptions: Options{AutoRoute: true, Inet6Address: []netip.Prefix{prefix}},
		Handler:    &localICMPTestHandler{},
		Tun:        &MemoryTun{},
	})
	require.NoError(t, err)
	platformIO := &localICMPTestIO{}
	engine := &goEngine{stack: stack, platformIO: platformIO}

	// Craft IPv6 packet with ICMPv4 next header: must be ignored rather than parsed as IPv4.
	packet := make([]byte, header.IPv6MinimumSize+header.ICMPv4MinimumSize)
	ipHdr := header.IPv6(packet)
	ipHdr.Encode(&header.IPv6Fields{
		PayloadLength:     header.ICMPv4MinimumSize,
		TransportProtocol: header.ICMPv4ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           netip.MustParseAddr("2001:db8::1"),
		DstAddr:           prefix.Addr(),
	})
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	icmpHdr.SetType(header.ICMPv4Echo)
	icmpHdr.SetIdent(1)
	icmpHdr.SetSequence(1)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))

	buffer := buf.NewSize(32 + len(packet))
	defer buffer.Release()
	buffer.Resize(32, len(packet))
	copy(buffer.Bytes(), packet)
	engine.processFrame(&goFrame{buffer: buffer})
	require.Empty(t, platformIO.packets)
}

func TestPacketEndpointsPreservesICMPEchoReplyWhileForwardRejects(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		src := netip.MustParseAddr("172.18.0.2")
		dst := netip.MustParseAddr("1.1.1.1")
		req := buildICMPv4EchoPacket(src, dst)
		echoID := header.ICMPv4(header.IPv4(req).Payload()).Ident()

		proto, pSrc, pDst := PacketEndpoints(req)
		require.Equal(t, uint8(header.ICMPv4ProtocolNumber), proto)
		require.Equal(t, netip.AddrPortFrom(src, echoID), pSrc)
		require.Equal(t, netip.AddrPortFrom(dst, echoID), pDst)

		reply := buildICMPv4EchoPacket(dst, src)
		replyICMP := header.ICMPv4(header.IPv4(reply).Payload())
		replyICMP.SetType(header.ICMPv4EchoReply)
		replyICMP.SetChecksum(0)
		replyICMP.SetChecksum(header.ICMPv4Checksum(replyICMP, 0))

		proto, pSrc, pDst = PacketEndpoints(reply)
		require.Equal(t, uint8(header.ICMPv4ProtocolNumber), proto)
		require.Equal(t, netip.AddrPortFrom(dst, echoID), pSrc)
		require.Equal(t, netip.AddrPortFrom(src, echoID), pDst)

		parsed, ok := parseForwardPacket(reply)
		require.True(t, ok)
		require.False(t, parsed.isICMPEchoRequest())
		require.True(t, parsed.isICMPEchoReply())
	})
	t.Run("IPv6", func(t *testing.T) {
		src := netip.MustParseAddr("fdfe:dcba:9876::2")
		dst := netip.MustParseAddr("2606:4700:4700::1111")
		req := buildICMPv6EchoPacket(src, dst)
		echoID := header.ICMPv6(header.IPv6(req).Payload()).Ident()

		proto, pSrc, pDst := PacketEndpoints(req)
		require.Equal(t, uint8(header.ICMPv6ProtocolNumber), proto)
		require.Equal(t, netip.AddrPortFrom(src, echoID), pSrc)
		require.Equal(t, netip.AddrPortFrom(dst, echoID), pDst)

		reply := buildICMPv6EchoPacket(dst, src)
		replyIP := header.IPv6(reply)
		replyICMP := header.ICMPv6(replyIP.Payload())
		replyICMP.SetType(header.ICMPv6EchoReply)
		replyICMP.SetChecksum(0)
		replyICMP.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
			Header: replyICMP,
			Src:    replyIP.SourceAddressSlice(),
			Dst:    replyIP.DestinationAddressSlice(),
		}))

		proto, pSrc, pDst = PacketEndpoints(reply)
		require.Equal(t, uint8(header.ICMPv6ProtocolNumber), proto)
		require.Equal(t, netip.AddrPortFrom(dst, echoID), pSrc)
		require.Equal(t, netip.AddrPortFrom(src, echoID), pDst)

		parsed, ok := parseForwardPacket(reply)
		require.True(t, ok)
		require.False(t, parsed.isICMPEchoRequest())
		require.True(t, parsed.isICMPEchoReply())
	})
}
