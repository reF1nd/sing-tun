package tun

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

type icmpTestWriteback struct {
	packets [][]byte
}

func (w *icmpTestWriteback) ReturnHeadroom() int { return 0 }

func (w *icmpTestWriteback) WriteReturnPackets(packets [][]byte) error {
	for _, packet := range packets {
		w.packets = append(w.packets, append([]byte(nil), packet...))
	}
	return nil
}

type icmpTestPort struct {
	addr4      netip.Addr
	addr6      netip.Addr
	mtu        uint32
	written    [][]byte
	returnPath Return
}

func (p *icmpTestPort) PortAddresses() (netip.Addr, netip.Addr) { return p.addr4, p.addr6 }
func (p *icmpTestPort) PortMTU() uint32                         { return p.mtu }
func (p *icmpTestPort) AttachReturn(r Return) error {
	p.returnPath = r
	return nil
}
func (p *icmpTestPort) DetachReturn(r Return) error {
	if p.returnPath == r {
		p.returnPath = nil
	}
	return nil
}
func (p *icmpTestPort) WritePackets(packets [][]byte) error {
	for _, packet := range packets {
		p.written = append(p.written, append([]byte(nil), packet...))
	}
	return nil
}

type icmpTestHandler struct {
	Handler
	verdict FlowVerdict
	judged  int
}

func (h *icmpTestHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	h.judged++
	return h.verdict
}

func buildICMPv4Packet(src, dst netip.Addr, icmpType header.ICMPv4Type, code header.ICMPv4Code, id, seq uint16, payload []byte) []byte {
	packet := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(payload))
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
		TTL:         64,
	})
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	icmpHdr.SetType(icmpType)
	icmpHdr.SetCode(code)
	icmpHdr.SetIdent(id)
	icmpHdr.SetSequence(seq)
	copy(icmpHdr[header.ICMPv4MinimumSize:], payload)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	return packet
}

func buildICMPv6Packet(src, dst netip.Addr, icmpType header.ICMPv6Type, code header.ICMPv6Code, id, seq uint16, payload []byte) []byte {
	packet := make([]byte, header.IPv6MinimumSize+header.ICMPv6MinimumSize+len(payload))
	ipHdr := header.IPv6(packet)
	ipHdr.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.ICMPv6MinimumSize + len(payload)),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           src,
		DstAddr:           dst,
	})
	icmpHdr := header.ICMPv6(ipHdr.Payload())
	icmpHdr.SetType(icmpType)
	icmpHdr.SetCode(code)
	icmpHdr.SetIdent(id)
	icmpHdr.SetSequence(seq)
	copy(icmpHdr[header.ICMPv6MinimumSize:], payload)
	icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmpHdr,
		Src:    src.AsSlice(),
		Dst:    dst.AsSlice(),
	}))
	return packet
}

func buildICMPv4TimeExceededPacket(src, dst netip.Addr, inner []byte) []byte {
	packet := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(inner))
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
		TTL:         64,
	})
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	icmpHdr.SetType(header.ICMPv4TimeExceeded)
	icmpHdr.SetCode(header.ICMPv4TTLExceeded)
	copy(icmpHdr[header.ICMPv4MinimumSize:], inner)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	return packet
}

func buildICMPv6TimeExceededPacket(src, dst netip.Addr, inner []byte) []byte {
	packet := make([]byte, header.IPv6MinimumSize+header.ICMPv6ErrorHeaderSize+len(inner))
	ipHdr := header.IPv6(packet)
	ipHdr.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.ICMPv6ErrorHeaderSize + len(inner)),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           src,
		DstAddr:           dst,
	})
	icmpHdr := header.ICMPv6(ipHdr.Payload())
	icmpHdr.SetType(header.ICMPv6TimeExceeded)
	icmpHdr.SetCode(0)
	copy(icmpHdr[header.ICMPv6ErrorHeaderSize:], inner)
	icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmpHdr,
		Src:    src.AsSlice(),
		Dst:    dst.AsSlice(),
	}))
	return packet
}

func TestForwardDispatcherICMPEchoDirectionMatching(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ipv6      bool
		clientIP  netip.Addr
		portIP    netip.Addr
		peerIP    netip.Addr
		routerIP  netip.Addr
		buildReq  func(src, dst netip.Addr, id uint16) []byte
		buildRep  func(src, dst netip.Addr, id uint16) []byte
		buildBadC func(src, dst netip.Addr, id uint16, reply bool) []byte
		buildErr  func(src, dst netip.Addr, inner []byte) []byte
	}{
		{
			name:     "IPv4",
			ipv6:     false,
			clientIP: netip.MustParseAddr("172.18.0.1"),
			portIP:   netip.MustParseAddr("172.16.3.2"),
			peerIP:   netip.MustParseAddr("172.16.3.1"),
			routerIP: netip.MustParseAddr("172.16.3.254"),
			buildReq: func(src, dst netip.Addr, id uint16) []byte {
				return buildICMPv4Packet(src, dst, header.ICMPv4Echo, 0, id, 1, []byte("ping"))
			},
			buildRep: func(src, dst netip.Addr, id uint16) []byte {
				return buildICMPv4Packet(src, dst, header.ICMPv4EchoReply, 0, id, 1, []byte("ping"))
			},
			buildBadC: func(src, dst netip.Addr, id uint16, reply bool) []byte {
				typ := header.ICMPv4Echo
				if reply {
					typ = header.ICMPv4EchoReply
				}
				return buildICMPv4Packet(src, dst, typ, 1, id, 1, []byte("ping"))
			},
			buildErr: buildICMPv4TimeExceededPacket,
		},
		{
			name:     "IPv6",
			ipv6:     true,
			clientIP: netip.MustParseAddr("fdfe:dcba:9876::1"),
			portIP:   netip.MustParseAddr("fd45:daa::2"),
			peerIP:   netip.MustParseAddr("fd45:daa::1"),
			routerIP: netip.MustParseAddr("fd45:daa::ff"),
			buildReq: func(src, dst netip.Addr, id uint16) []byte {
				return buildICMPv6Packet(src, dst, header.ICMPv6EchoRequest, 0, id, 1, []byte("ping"))
			},
			buildRep: func(src, dst netip.Addr, id uint16) []byte {
				return buildICMPv6Packet(src, dst, header.ICMPv6EchoReply, 0, id, 1, []byte("ping"))
			},
			buildBadC: func(src, dst netip.Addr, id uint16, reply bool) []byte {
				typ := header.ICMPv6EchoRequest
				if reply {
					typ = header.ICMPv6EchoReply
				}
				return buildICMPv6Packet(src, dst, typ, 1, id, 1, []byte("ping"))
			},
			buildErr: buildICMPv6TimeExceededPacket,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := &icmpTestPort{mtu: 1400}
			if tc.ipv6 {
				port.addr6 = tc.portIP
			} else {
				port.addr4 = tc.portIP
			}
			wb := &icmpTestWriteback{}
			handler := &icmpTestHandler{verdict: FlowVerdict{Action: ActionFlow, Port: port}}
			dispatcher := NewForwardDispatcher(handler, wb, logger.NOP(), 0, 0)
			defer dispatcher.Close()

			const id = uint16(0x1234)

			// Unsolicited Echo Reply or non-zero code Request on forward path must not install or match flow.
			require.False(t, dispatcher.Dispatch(tc.buildRep(tc.clientIP, tc.peerIP, id)))
			require.False(t, dispatcher.Dispatch(tc.buildBadC(tc.clientIP, tc.peerIP, id, false)))
			require.Zero(t, handler.judged)

			// Valid Echo Request installs forward flow and translates source -> portIP.
			require.True(t, dispatcher.Dispatch(tc.buildReq(tc.clientIP, tc.peerIP, id)))
			dispatcher.Flush()
			require.Equal(t, 1, handler.judged)
			require.Len(t, port.written, 1)

			// Forward Echo Reply matching existing flowKey must NOT hit cached forward entry.
			require.False(t, dispatcher.Dispatch(tc.buildRep(tc.clientIP, tc.peerIP, id)))
			dispatcher.Flush()
			require.Len(t, port.written, 1)

			// Extract translated selector from forwarded packet.
			var natID uint16
			if tc.ipv6 {
				natID = header.ICMPv6(header.IPv6(port.written[0]).Payload()).Ident()
			} else {
				natID = header.ICMPv4(header.IPv4(port.written[0]).Payload()).Ident()
			}

			// Hairpinned Echo Request (or non-zero Code Reply) on reverse path must pass through unconsumed.
			hairpinReq := tc.buildReq(tc.peerIP, tc.portIP, natID)
			unconsumed := port.returnPath.ReturnPackets([][]byte{hairpinReq})
			require.Len(t, unconsumed, 1)
			require.Empty(t, wb.packets)

			badCodeRep := tc.buildBadC(tc.peerIP, tc.portIP, natID, true)
			unconsumed = port.returnPath.ReturnPackets([][]byte{badCodeRep})
			require.Len(t, unconsumed, 1)
			require.Empty(t, wb.packets)

			// Valid Echo Reply consumes packet and writes back to clientIP with original id.
			validRep := tc.buildRep(tc.peerIP, tc.portIP, natID)
			unconsumed = port.returnPath.ReturnPackets([][]byte{validRep})
			require.Empty(t, unconsumed)
			require.Len(t, wb.packets, 1)

			// ICMP Error embedding Echo Reply must NOT match forward flow.
			errWithReply := tc.buildErr(tc.routerIP, tc.portIP, tc.buildRep(tc.portIP, tc.peerIP, natID))
			unconsumed = port.returnPath.ReturnPackets([][]byte{errWithReply})
			require.Len(t, unconsumed, 1)
			require.Len(t, wb.packets, 1)

			// ICMP Error embedding valid Echo Request matches forward flow and writes back.
			errWithReq := tc.buildErr(tc.routerIP, tc.portIP, tc.buildReq(tc.portIP, tc.peerIP, natID))
			unconsumed = port.returnPath.ReturnPackets([][]byte{errWithReq})
			require.Empty(t, unconsumed)
			require.Len(t, wb.packets, 2)
		})
	}
}

func TestForwardDispatcherSelfHairpinDoesNotLoop(t *testing.T) {
	clientIP := netip.MustParseAddr("172.18.0.1")
	selfIP := netip.MustParseAddr("172.16.3.2")
	port := &icmpTestPort{addr4: selfIP, mtu: 1400}
	wb := &icmpTestWriteback{}
	handler := &icmpTestHandler{verdict: FlowVerdict{Action: ActionFlow, Port: port}}
	dispatcher := NewForwardDispatcher(handler, wb, logger.NOP(), 0, 0)
	defer dispatcher.Close()

	// Simulate pinging endpoint's own IP (post-SNAT src == dst == selfIP).
	require.True(t, dispatcher.Dispatch(buildICMPv4Packet(clientIP, selfIP, header.ICMPv4Echo, 0, 0x4242, 1, []byte("self"))))
	dispatcher.Flush()
	require.Len(t, port.written, 1)
	natID := header.ICMPv4(header.IPv4(port.written[0]).Payload()).Ident()

	// Hairpinned Echo Request (src == dst == selfIP) must NOT match reverse flow.
	hairpinned := buildICMPv4Packet(selfIP, selfIP, header.ICMPv4Echo, 0, natID, 1, []byte("self"))
	unconsumed := port.returnPath.ReturnPackets([][]byte{hairpinned})
	require.Len(t, unconsumed, 1)
	require.Empty(t, wb.packets)

	// Genuine Echo Reply (src == dst == selfIP) matches reverse flow cleanly.
	reply := buildICMPv4Packet(selfIP, selfIP, header.ICMPv4EchoReply, 0, natID, 1, []byte("self"))
	unconsumed = port.returnPath.ReturnPackets([][]byte{reply})
	require.Empty(t, unconsumed)
	require.Len(t, wb.packets, 1)
}

func TestParseEmbeddedRejectsFamilyMismatch(t *testing.T) {
	// IPv4 header claiming ICMPv6 protocol must not be flagged as icmpEchoRequest.
	packet := make([]byte, header.IPv4MinimumSize+header.ICMPv6MinimumSize)
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		Protocol:    uint8(header.ICMPv6ProtocolNumber),
		SrcAddr:     netip.MustParseAddr("172.16.3.2"),
		DstAddr:     netip.MustParseAddr("172.16.3.1"),
		TTL:         64,
	})
	icmp6 := header.ICMPv6(ipHdr.Payload())
	icmp6.SetType(header.ICMPv6EchoRequest)
	icmp6.SetCode(0)
	icmp6.SetIdent(7)

	embedded, ok := parseEmbedded(packet)
	require.True(t, ok)
	require.False(t, embedded.icmpEchoRequest)
}
