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

	forwarder := NewICMPForwarder(nil, nil, logger.NOP())
	forwarder.flows[icmpFlowKey{source: src, destination: dst, identifier: id}] = &icmpFlow{
		deadline: time.Now().Add(defaultICMPTimeout),
	}
	forwarder.flows[icmpFlowKey{v6: true, source: src6, destination: dst6, identifier: id}] = &icmpFlow{
		deadline: time.Now().Add(defaultICMPTimeout),
	}

	// Non-zero code Echo Reply (IPv4 & IPv6) must be rejected before lookup/writeBack.
	badV4Reply := buildICMPv4Packet(dst, src, header.ICMPv4EchoReply, 1, id, 1, nil)
	require.False(t, forwarder.returnPacket(badV4Reply))

	badV6Reply := buildICMPv6Packet(dst6, src6, header.ICMPv6EchoReply, 1, id, 1, nil)
	require.False(t, forwarder.returnPacket(badV6Reply))

	// Hairpinned Echo Request (IPv4 & IPv6) must be rejected.
	v4Req := buildICMPv4Packet(dst, src, header.ICMPv4Echo, 0, id, 1, nil)
	require.False(t, forwarder.returnPacket(v4Req))

	v6Req := buildICMPv6Packet(dst6, src6, header.ICMPv6EchoRequest, 0, id, 1, nil)
	require.False(t, forwarder.returnPacket(v6Req))

	// ICMPv4 Error embedding Echo Reply (instead of Echo Request) must not match.
	errWithReply := buildICMPv4TimeExceededPacket(router, src, buildICMPv4Packet(src, dst, header.ICMPv4EchoReply, 0, id, 1, nil))
	require.False(t, forwarder.returnPacket(errWithReply))

	dstUnreachWithReply := append([]byte(nil), errWithReply...)
	dstUnreachIP := header.IPv4(dstUnreachWithReply)
	dstUnreachICMP := header.ICMPv4(dstUnreachIP.Payload())
	dstUnreachICMP.SetType(header.ICMPv4DstUnreachable)
	dstUnreachICMP.SetCode(header.ICMPv4HostUnreachable)
	dstUnreachICMP.SetChecksum(0)
	dstUnreachICMP.SetChecksum(header.ICMPv4Checksum(dstUnreachICMP, 0))
	require.False(t, forwarder.returnPacket(dstUnreachWithReply))

	// ICMPv4 Error embedding non-zero code Echo Request must not match.
	errWithBadCode := buildICMPv4TimeExceededPacket(router, src, buildICMPv4Packet(src, dst, header.ICMPv4Echo, 1, id, 1, nil))
	require.False(t, forwarder.returnPacket(errWithBadCode))
}
