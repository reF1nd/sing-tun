package tun

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestSystemAcceptLoopSourceAddresses(t *testing.T) {
	system := System{
		inet4NextAddress: netip.MustParseAddr("172.18.0.2"),
		inet6NextAddress: netip.MustParseAddr("fdfe:dcba:9876::2"),
	}

	testCases := []struct {
		name   string
		remote netip.Addr
		valid  bool
	}{
		{
			name:   "IPv4 TUN peer",
			remote: netip.MustParseAddr("172.18.0.2"),
			valid:  true,
		},
		{
			name:   "IPv4-mapped TUN peer",
			remote: netip.MustParseAddr("::ffff:172.18.0.2"),
			valid:  true,
		},
		{
			name:   "IPv6 TUN peer",
			remote: netip.MustParseAddr("fdfe:dcba:9876::2"),
			valid:  true,
		},
		{
			name:   "TUN interface address",
			remote: netip.MustParseAddr("172.18.0.1"),
			valid:  false,
		},
		{
			name:   "external address",
			remote: netip.MustParseAddr("2001:db8::1"),
			valid:  false,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			require.Equal(t, testCase.valid, system.isTCPSourceAddress(testCase.remote))
		})
	}
}

type testAcceptConn struct {
	net.Conn
	remoteAddr net.Addr
	closed     atomic.Bool
}

func (c *testAcceptConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *testAcceptConn) Close() error {
	c.closed.Store(true)
	return nil
}

type testAcceptListener struct {
	conns []*testAcceptConn
	index int
}

func (l *testAcceptListener) Accept() (net.Conn, error) {
	if l.index >= len(l.conns) {
		return nil, net.ErrClosed
	}
	conn := l.conns[l.index]
	l.index++
	return conn, nil
}

func (l *testAcceptListener) Close() error {
	return nil
}

func (l *testAcceptListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv6unspecified}
}

type testAcceptedConnection struct {
	conn        net.Conn
	source      M.Socksaddr
	destination M.Socksaddr
}

type testAcceptHandler struct {
	Handler
	accepted chan testAcceptedConnection
}

func (h *testAcceptHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.accepted <- testAcceptedConnection{
		conn:        conn,
		source:      source,
		destination: destination,
	}
}

func TestSystemAcceptLoopSessionRoutingAndClose(t *testing.T) {
	ctx := t.Context()
	tcpNat4 := NewNat(ctx)
	tcpNat6 := NewNat(ctx)

	v4Source := netip.MustParseAddrPort("172.18.0.1:40001")
	v4Destination := netip.MustParseAddrPort("198.51.100.1:443")
	v4Port := tcpNat4.Lookup(v4Source, v4Destination, header.TCPFlagSyn)
	require.NotZero(t, v4Port)

	v6Source := netip.MustParseAddrPort("[fdfe:dcba:9876::1]:40002")
	v6Destination := netip.MustParseAddrPort("[2001:db8::1]:443")
	v6Port := tcpNat6.Lookup(v6Source, v6Destination, header.TCPFlagSyn)
	require.NotZero(t, v6Port)

	invalidSourceConn := &testAcceptConn{
		remoteAddr: &net.TCPAddr{IP: net.ParseIP("2001:db8::99"), Port: int(v4Port)},
	}
	missingSessionConn := &testAcceptConn{
		remoteAddr: &net.TCPAddr{IP: net.ParseIP("172.18.0.2"), Port: int(v4Port) + 1},
	}
	mappedV4Conn := &testAcceptConn{
		remoteAddr: &net.TCPAddr{IP: net.ParseIP("::ffff:172.18.0.2"), Port: int(v4Port)},
	}
	v6Conn := &testAcceptConn{
		remoteAddr: &net.TCPAddr{IP: net.ParseIP("fdfe:dcba:9876::2"), Port: int(v6Port)},
	}

	handler := &testAcceptHandler{
		accepted: make(chan testAcceptedConnection, 4),
	}
	system := System{
		ctx:              ctx,
		logger:           logger.NOP(),
		handler:          handler,
		inet4NextAddress: netip.MustParseAddr("172.18.0.2"),
		inet6NextAddress: netip.MustParseAddr("fdfe:dcba:9876::2"),
		tcpNat4:          tcpNat4,
		tcpNat6:          tcpNat6,
	}

	listener := &testAcceptListener{
		conns: []*testAcceptConn{invalidSourceConn, missingSessionConn, mappedV4Conn, v6Conn},
	}
	system.acceptLoop(listener)

	require.True(t, invalidSourceConn.closed.Load())
	require.True(t, missingSessionConn.closed.Load())
	require.False(t, mappedV4Conn.closed.Load())
	require.False(t, v6Conn.closed.Load())

	received := make(map[net.Conn]testAcceptedConnection, 2)
	for range 2 {
		select {
		case item := <-handler.accepted:
			received[item.conn] = item
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for accepted connections")
		}
	}
	require.Len(t, received, 2)
	require.Equal(t, M.SocksaddrFromNetIP(v4Source), received[mappedV4Conn].source)
	require.Equal(t, M.SocksaddrFromNetIP(v4Destination), received[mappedV4Conn].destination)
	require.Equal(t, M.SocksaddrFromNetIP(v6Source), received[v6Conn].source)
	require.Equal(t, M.SocksaddrFromNetIP(v6Destination), received[v6Conn].destination)
	require.Empty(t, handler.accepted)
}
