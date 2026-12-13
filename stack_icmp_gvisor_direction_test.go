//go:build with_gvisor

package tun

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestGVisorICMPForwarderReturnDirectionGuards(t *testing.T) {
	src := netip.MustParseAddr("172.18.0.1")
	dst := netip.MustParseAddr("172.16.3.1")
	router := netip.MustParseAddr("172.16.3.254")
	src6 := netip.MustParseAddr("fdfe:dcba:9876::1")
	dst6 := netip.MustParseAddr("fd45:daa::1")
	const id = uint16(0x7777)

	forwarder := NewICMPForwarder(nil, nil, nil, logger.NOP())
	forwarder.flows[icmpFlowKey{source: src, destination: dst, identifier: id}] = &icmpFlow{
		deadline: time.Now().Add(defaultICMPTimeout),
	}
	forwarder.flows[icmpFlowKey{v6: true, source: src6, destination: dst6, identifier: id}] = &icmpFlow{
		deadline: time.Now().Add(defaultICMPTimeout),
	}

	// Non-zero code Echo Reply (IPv4 & IPv6) must be rejected before lookup/writeBack.
	badV4Reply := buildICMPv4PacketWithType(dst, src, header.ICMPv4EchoReply, 1, id, 1)
	require.False(t, forwarder.returnPacket(badV4Reply))

	badV6Reply := buildICMPv6PacketWithType(dst6, src6, header.ICMPv6EchoReply, 1, id, 1)
	require.False(t, forwarder.returnPacket(badV6Reply))

	// Hairpinned Echo Request (IPv4 & IPv6) must be rejected.
	v4Req := buildICMPv4PacketWithType(dst, src, header.ICMPv4Echo, 0, id, 1)
	require.False(t, forwarder.returnPacket(v4Req))

	v6Req := buildICMPv6PacketWithType(dst6, src6, header.ICMPv6EchoRequest, 0, id, 1)
	require.False(t, forwarder.returnPacket(v6Req))

	// ICMPv4 Error (TimeExceeded & DstUnreachable) embedding Echo Reply must not match.
	errWithReply := buildICMPv4ErrorPacket(router, src, header.ICMPv4TimeExceeded, 0, buildICMPv4PacketWithType(src, dst, header.ICMPv4EchoReply, 0, id, 1))
	require.False(t, forwarder.returnPacket(errWithReply))

	unreachWithReply := buildICMPv4ErrorPacket(router, src, header.ICMPv4DstUnreachable, 0, buildICMPv4PacketWithType(src, dst, header.ICMPv4EchoReply, 0, id, 1))
	require.False(t, forwarder.returnPacket(unreachWithReply))

	// ICMPv4 Error embedding non-zero code Echo Request must not match.
	errWithBadCode := buildICMPv4ErrorPacket(router, src, header.ICMPv4TimeExceeded, 0, buildICMPv4PacketWithType(src, dst, header.ICMPv4Echo, 1, id, 1))
	require.False(t, forwarder.returnPacket(errWithBadCode))
}
