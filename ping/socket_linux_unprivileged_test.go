package ping

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"

	"github.com/stretchr/testify/require"
)

func TestUnprivilegedConnPruneExpiredMappings(t *testing.T) {
	now := time.Unix(100, 0)
	conn := &UnprivilegedConn{
		idleTimeout: time.Second,
		mapping: map[uint16]*unprivilegedSocket{
			1: {lastUsed: now.Add(-2 * time.Second)},
			2: {lastUsed: now},
		},
	}

	conn.mappingAccess.Lock()
	conn.pruneExpiredMappingsLocked(now)
	conn.mappingAccess.Unlock()

	require.NotContains(t, conn.mapping, uint16(1))
	require.Contains(t, conn.mapping, uint16(2))
}

func TestUnprivilegedConnEvictOldestMapping(t *testing.T) {
	now := time.Unix(100, 0)
	conn := &UnprivilegedConn{
		mapping: make(map[uint16]*unprivilegedSocket),
	}
	for i := range maxUnprivilegedConnMappings {
		conn.mapping[uint16(i)] = &unprivilegedSocket{
			lastUsed: now.Add(time.Duration(i) * time.Second),
		}
	}

	conn.mappingAccess.Lock()
	conn.evictOldestMappingLocked()
	conn.mappingAccess.Unlock()

	require.Len(t, conn.mapping, maxUnprivilegedConnMappings-1)
	require.NotContains(t, conn.mapping, uint16(0))
	require.Contains(t, conn.mapping, uint16(maxUnprivilegedConnMappings-1))
}

func TestUnprivilegedConnEvictionStopsBlockedResponse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	sender, err := net.DialUDP("udp4", nil, socket.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer sender.Close()
	beforeSend := make(chan struct{}, 2)
	conn := &UnprivilegedConn{
		ctx:          ctx,
		cancel:       cancel,
		destination:  netip.MustParseAddr("192.0.2.1"),
		receiveChan:  make(chan *unprivilegedResponse),
		mapping:      make(map[uint16]*unprivilegedSocket),
		onBeforeSend: func() { beforeSend <- struct{}{} },
	}
	entry := &unprivilegedSocket{conn: socket, lastUsed: time.Unix(100, 0), done: make(chan struct{})}
	conn.mapping[1] = entry
	exited := make(chan struct{})
	go func() {
		conn.fetchResponse(entry, 1)
		close(exited)
	}()
	// The first reply shows that responses are delivered; the second leaves the
	// goroutine blocked on a reader that stopped reading.
	reply := make([]byte, header.ICMPv4MinimumSize)
	for range 2 {
		_, err = sender.Write(reply)
		require.NoError(t, err)
	}
	select {
	case <-beforeSend:
	case <-time.After(5 * time.Second):
		t.Fatal("first response was not read")
	}
	select {
	case response := <-conn.receiveChan:
		response.Buffer.Release()
		response.Cmsg.Release()
	case <-time.After(5 * time.Second):
		t.Fatal("response was not delivered")
	}
	select {
	case <-beforeSend:
	case <-time.After(5 * time.Second):
		t.Fatal("second response did not reach blocked send")
	}

	replacement := &unprivilegedSocket{lastUsed: entry.lastUsed.Add(2 * time.Second)}
	conn.mappingAccess.Lock()
	for identifier := uint16(2); len(conn.mapping) < maxUnprivilegedConnMappings; identifier++ {
		conn.mapping[identifier] = &unprivilegedSocket{lastUsed: entry.lastUsed.Add(time.Second)}
	}
	conn.evictOldestMappingLocked()
	require.NotContains(t, conn.mapping, uint16(1))
	// Immediately reuse the evicted identifier before the old worker exits.
	conn.mapping[1] = replacement
	conn.mappingAccess.Unlock()

	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("response goroutine of an evicted mapping is still blocked")
	}
	conn.mappingAccess.Lock()
	require.Same(t, replacement, conn.mapping[1], "evicted worker must not remove a reused identifier mapping")
	conn.mappingAccess.Unlock()
}

func TestUnprivilegedConnIdleTimeoutStopsBlockedResponse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	sender, err := net.DialUDP("udp4", nil, socket.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer sender.Close()
	beforeSend := make(chan struct{}, 1)
	conn := &UnprivilegedConn{
		ctx:          ctx,
		cancel:       cancel,
		destination:  netip.MustParseAddr("192.0.2.1"),
		idleTimeout:  60 * time.Millisecond,
		receiveChan:  make(chan *unprivilegedResponse),
		mapping:      make(map[uint16]*unprivilegedSocket),
		onBeforeSend: func() { beforeSend <- struct{}{} },
	}
	entry := &unprivilegedSocket{conn: socket, lastUsed: time.Now(), done: make(chan struct{})}
	conn.mapping[1] = entry
	exited := make(chan struct{})
	go func() {
		conn.fetchResponse(entry, 1)
		close(exited)
	}()
	reply := make([]byte, header.ICMPv4MinimumSize)
	_, err = sender.Write(reply)
	require.NoError(t, err)
	select {
	case <-beforeSend:
	case <-time.After(5 * time.Second):
		t.Fatal("response did not reach blocked send")
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("blocked response goroutine did not exit after idleTimeout")
	}
	conn.mappingAccess.Lock()
	require.NotContains(t, conn.mapping, uint16(1))
	conn.mappingAccess.Unlock()
}
