//go:build linux

package tun

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type redirectedDNSPacket struct {
	payload     []byte
	source      M.Socksaddr
	destination M.Socksaddr
	headroom    int
}

type redirectedPacketSession struct {
	source      M.Socksaddr
	destination M.Socksaddr
	payload     []byte
	headroom    int
}

type redirectListenerTestHandler struct {
	destination chan M.Socksaddr
	dnsPackets  chan redirectedDNSPacket
	udpSessions chan redirectedPacketSession
	holdUDP     <-chan struct{}
}

func (h *redirectListenerTestHandler) JudgeFlow(_ uint8, _, _ netip.AddrPort, _ []byte) FlowVerdict {
	return FlowVerdict{Action: ActionAccept}
}

func (h *redirectListenerTestHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	defer conn.Close()
	if h.destination != nil {
		h.destination <- destination
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.CopyN(conn, conn, 4)
}

func (h *redirectListenerTestHandler) NewDNSPacket(packet []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	headroom := N.CalculateFrontHeadroom(writer)
	copied := append([]byte(nil), packet...)
	if h.dnsPackets != nil {
		h.dnsPackets <- redirectedDNSPacket{
			payload:     copied,
			source:      source,
			destination: destination,
			headroom:    headroom,
		}
	}
	reply := buf.NewSize(headroom + len(copied))
	reply.Resize(headroom, 0)
	_, _ = reply.Write(copied)
	_ = writer.WritePacket(reply, source)
}

func (h *redirectListenerTestHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	defer conn.Close()
	headroom := N.CalculateFrontHeadroom(conn)
	buffer := buf.NewSize(headroom + 256)
	buffer.Resize(headroom, 0)
	dest, err := conn.ReadPacket(buffer)
	if err != nil {
		buffer.Release()
		return
	}
	copied := append([]byte(nil), buffer.Bytes()...)
	if h.udpSessions != nil {
		h.udpSessions <- redirectedPacketSession{
			source:      source,
			destination: dest,
			payload:     copied,
			headroom:    headroom,
		}
	}
	reply := buf.NewSize(headroom + len(copied))
	reply.Resize(headroom, 0)
	_, _ = reply.Write(copied)
	buffer.Release()
	_ = conn.WritePacket(reply, dest)
	if h.holdUDP != nil {
		<-h.holdUDP
	}
}

func TestRedirectServerExternalListener(t *testing.T) {
	listener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	handler := &redirectListenerTestHandler{
		destination: make(chan M.Socksaddr, 1),
		dnsPackets:  make(chan redirectedDNSPacket, 1),
	}
	server := NewRedirectServer(context.Background(), handler, logger.NOP(), netip.IPv6Unspecified(), &Options{
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
		DNSMode:      DNSModeHijack,
	}, nil)
	// The transparent IPv6 path reports the accepted socket's local address.
	server.SetExternalTransparent()
	if err = server.StartWithListener(listener); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if !server.hijackDNS || server.dnsServer4 != netip.MustParseAddr("172.19.0.2") || server.dnsServer6 != netip.MustParseAddr("fdfe:dcba:9876::2") {
		t.Fatalf("StartWithListener did not initialize DNS fields: hijack=%v dns4=%v dns6=%v", server.hijackDNS, server.dnsServer4, server.dnsServer6)
	}
	if server.Port() != uint16(listener.Addr().(*net.TCPAddr).Port) {
		t.Fatal("listener port changed")
	}

	// Verify StartWithListener also initializes the external IPv6 UDP DNS packet socketpair.
	packetFD, err := server.PacketFileDescriptor()
	if err != nil {
		t.Fatalf("PacketFileDescriptor failed after StartWithListener: %v", err)
	}
	peerSocket, err := newRedirectPacketSocket(packetFD)
	if err != nil {
		t.Fatalf("newRedirectPacketSocket failed: %v", err)
	}
	defer peerSocket.Close()

	dnsFlow := redirectPacketFlow{
		source:         netip.MustParseAddrPort("[fe80::1234]:53001"),
		destination:    netip.MustParseAddr("fe80::1"),
		interfaceIndex: 7,
	}
	queryBuf := buf.NewSize(peerSocket.FrontHeadroom() + 4)
	queryBuf.Resize(peerSocket.FrontHeadroom(), 0)
	_, _ = queryBuf.Write([]byte("dns6"))
	if err = peerSocket.WritePacket(queryBuf, dnsFlow); err != nil {
		t.Fatalf("write DNS packet over socketpair: %v", err)
	}
	select {
	case got := <-handler.dnsPackets:
		if !bytes.Equal(got.payload, []byte("dns6")) {
			t.Fatalf("DNS payload = %q, want dns6", got.payload)
		}
		if got.source != M.SocksaddrFromNetIP(dnsFlow.source) {
			t.Fatalf("DNS source = %v, want %v", got.source, dnsFlow.source)
		}
		if got.destination != M.ParseSocksaddr("[fdfe:dcba:9876::2]:53") {
			t.Fatalf("DNS destination = %v, want [fdfe:dcba:9876::2]:53", got.destination)
		}
		if got.headroom != redirectPacketSocketHeaderSize {
			t.Fatalf("DNS writer headroom = %d, want %d", got.headroom, redirectPacketSocketHeaderSize)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("NewDNSPacket was not called")
	}
	replyBuf := make([]byte, redirectPacketBufferSize)
	_ = peerSocket.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	replyPayload, replyFlow, err := peerSocket.ReadPacket(replyBuf)
	if err != nil {
		t.Fatalf("read DNS reply from socketpair: %v", err)
	}
	if !bytes.Equal(replyPayload, []byte("dns6")) || replyFlow != dnsFlow {
		t.Fatalf("unexpected DNS reply: payload=%q flow=%+v want=%+v", replyPayload, replyFlow, dnsFlow)
	}

	conn, err := net.DialTimeout("tcp6", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var payload [4]byte
	if _, err = io.ReadFull(conn, payload[:]); err != nil {
		t.Fatal(err)
	}
	if string(payload[:]) != "ping" {
		t.Fatalf("unexpected echo: %q", payload)
	}
	select {
	case destination := <-handler.destination:
		if destination != M.SocksaddrFromNet(listener.Addr()) {
			t.Fatalf("destination = %v", destination)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler was not called")
	}
	if err = server.Close(); err != nil {
		t.Fatal(err)
	}
	_ = listener.SetDeadline(time.Now().Add(time.Second))
	if _, err = listener.AcceptTCP(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("external listener AcceptTCP err = %v, want net.ErrClosed", err)
	}
}

func TestRedirectServerExternalListenerExplicitDNS(t *testing.T) {
	listener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	holdUDP := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-holdUDP:
		default:
			close(holdUDP)
		}
	})
	handler := &redirectListenerTestHandler{
		udpSessions: make(chan redirectedPacketSession, 2),
		holdUDP:     holdUDP,
	}
	explicitDNS := netip.MustParseAddr("2001:4860:4860::8888")
	server := NewRedirectServer(context.Background(), handler, logger.NOP(), netip.IPv6Unspecified(), &Options{
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
		DNSMode:      DNSModeHijack,
		DNSAddress:   []netip.Addr{explicitDNS},
	}, nil)
	server.SetExternalTransparent()
	if err = server.StartWithListener(listener); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if server.hijackDNS || server.dnsServer6 != explicitDNS {
		t.Fatalf("unexpected explicit DNS state: hijack=%v dns6=%v", server.hijackDNS, server.dnsServer6)
	}
	packetFD, err := server.PacketFileDescriptor()
	if err != nil {
		t.Fatalf("PacketFileDescriptor failed: %v", err)
	}
	peerSocket, err := newRedirectPacketSocket(packetFD)
	if err != nil {
		t.Fatalf("newRedirectPacketSocket failed: %v", err)
	}
	defer peerSocket.Close()

	// Send two packets with identical source/destination but distinct interface indexes
	// while keeping the first NAT session open until the second session is created and
	// replies. Without interfaceIndex in sessionKey, the second packet would reuse the
	// still-open first session instead of creating a new one and fail deterministically.
	for _, tc := range []struct {
		ifIndex int
		payload string
	}{
		{ifIndex: 3, payload: "if3"},
		{ifIndex: 4, payload: "if4"},
	} {
		flow := redirectPacketFlow{
			source:         netip.MustParseAddrPort("[fe80::55]:53002"),
			destination:    netip.MustParseAddr("fe80::1"),
			interfaceIndex: tc.ifIndex,
		}
		pkt := buf.NewSize(peerSocket.FrontHeadroom() + len(tc.payload))
		pkt.Resize(peerSocket.FrontHeadroom(), 0)
		_, _ = pkt.Write([]byte(tc.payload))
		if err = peerSocket.WritePacket(pkt, flow); err != nil {
			t.Fatalf("write packet ifIndex=%d: %v", tc.ifIndex, err)
		}
		select {
		case session := <-handler.udpSessions:
			if string(session.payload) != tc.payload {
				t.Fatalf("payload = %q, want %q", session.payload, tc.payload)
			}
			if session.destination != M.SocksaddrFrom(explicitDNS, 53) {
				t.Fatalf("destination = %v, want %v", session.destination, M.SocksaddrFrom(explicitDNS, 53))
			}
			if session.headroom != redirectPacketSocketHeaderSize {
				t.Fatalf("UDP conn headroom = %d, want %d", session.headroom, redirectPacketSocketHeaderSize)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("NewPacketConnectionEx not called for ifIndex=%d", tc.ifIndex)
		}
		replyBuf := make([]byte, redirectPacketBufferSize)
		_ = peerSocket.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		replyPayload, replyFlow, err := peerSocket.ReadPacket(replyBuf)
		if err != nil {
			t.Fatalf("read reply ifIndex=%d: %v", tc.ifIndex, err)
		}
		if string(replyPayload) != tc.payload || replyFlow != flow {
			t.Fatalf("reply mismatch for ifIndex=%d: payload=%q flow=%+v want=%+v", tc.ifIndex, replyPayload, replyFlow, flow)
		}
	}
	close(holdUDP)
}

func TestRedirectServerExternalListenerClosesOnInitError(t *testing.T) {
	listener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	server := NewRedirectServer(context.Background(), &redirectListenerTestHandler{}, logger.NOP(), netip.IPv6Unspecified(), &Options{
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/32")},
		DNSMode:      DNSModeHijack,
	}, nil)
	if err = server.StartWithListener(listener); err == nil {
		_ = server.Close()
		t.Fatal("expected StartWithListener to fail with /32 inet4_address")
	}
	_ = listener.SetDeadline(time.Now().Add(time.Second))
	if _, err = listener.AcceptTCP(); !errors.Is(err, net.ErrClosed) {
		_ = listener.Close()
		t.Fatalf("external listener AcceptTCP err = %v, want net.ErrClosed after StartWithListener failure", err)
	}
}
