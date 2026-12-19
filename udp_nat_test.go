package tun

import (
	"context"
	"io"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type testUDPNatHandler struct {
	conns chan N.PacketConn
}

func (h *testUDPNatHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.conns <- conn
}

type nopPacketWriter struct{}

func (nopPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	buffer.Release()
	return nil
}

func TestUDPNatReadPacketEmptyDatagrams(t *testing.T) {
	handler := &testUDPNatHandler{
		conns: make(chan N.PacketConn, 4),
	}
	nat := NewUDPNat(UDPNatOptions{
		Handler: handler,
		Prepare: func(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, t.Context(), nopPacketWriter{}, nil
		},
		Timeout: time.Minute,
		Logger:  logger.NOP(),
	})
	require.NoError(t, nat.Start())
	t.Cleanup(func() {
		_ = nat.Close()
	})

	source := M.SocksaddrFrom(netip.MustParseAddr("172.18.0.1"), 40000)
	dst1 := M.SocksaddrFrom(netip.MustParseAddr("198.51.100.1"), 5353)
	dst2 := M.SocksaddrFrom(netip.MustParseAddr("198.51.100.2"), 5354)
	dst3 := M.SocksaddrFrom(netip.MustParseAddr("198.51.100.3"), 5355)

	// Enqueue empty, empty, and non-empty packets via NewPacket.
	nat.NewPacket(nil, source, dst1, nil)
	var conn N.PacketConn
	select {
	case conn = <-handler.conns:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for UDP NAT connection")
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})

	nat.NewPacket([][]byte{{}}, source, dst2, nil)
	nat.NewPacket([][]byte{[]byte("hello")}, source, dst3, nil)

	// Read first empty datagram into buffer with headroom preserved.
	readBuf := buf.NewSize(64)
	readBuf.Resize(8, 0)
	addr, err := conn.ReadPacket(readBuf)
	require.NoError(t, err)
	require.Equal(t, dst1, addr)
	require.Equal(t, 8, readBuf.Start())
	require.Empty(t, readBuf.Bytes())
	readBuf.Release()

	// Read consecutive empty datagram.
	readBuf = buf.NewSize(64)
	addr, err = conn.ReadPacket(readBuf)
	require.NoError(t, err)
	require.Equal(t, dst2, addr)
	require.Empty(t, readBuf.Bytes())
	readBuf.Release()

	// Subsequent non-empty datagram continues normally on the same session.
	readBuf = buf.NewSize(64)
	addr, err = conn.ReadPacket(readBuf)
	require.NoError(t, err)
	require.Equal(t, dst3, addr)
	require.Equal(t, []byte("hello"), readBuf.Bytes())
	readBuf.Release()

	// NewPacketBatch path with empty and non-empty buffers.
	batchEmpty := buf.NewSize(16)
	batchData := buf.NewSize(16)
	_, err = batchData.Write([]byte("batch"))
	require.NoError(t, err)
	nat.NewPacketBatch([]*buf.Buffer{batchEmpty, batchData}, []M.Socksaddr{source, source}, dst1, nil)

	readBuf = buf.NewSize(64)
	addr, err = conn.ReadPacket(readBuf)
	require.NoError(t, err)
	require.Equal(t, dst1, addr)
	require.Empty(t, readBuf.Bytes())
	readBuf.Release()

	readBuf = buf.NewSize(64)
	addr, err = conn.ReadPacket(readBuf)
	require.NoError(t, err)
	require.Equal(t, dst1, addr)
	require.Equal(t, []byte("batch"), readBuf.Bytes())
	readBuf.Release()

	// Full destination buffer returns io.ErrShortBuffer even for an empty datagram.
	nat.NewPacket(nil, source, dst2, nil)
	fullBuf := buf.NewSize(4)
	_, err = fullBuf.Write([]byte("full"))
	require.NoError(t, err)
	require.True(t, fullBuf.IsFull())
	addr, err = conn.ReadPacket(fullBuf)
	require.ErrorIs(t, err, io.ErrShortBuffer)
	require.Equal(t, dst2, addr)
	fullBuf.Release()

	// Read deadline timeout and recovery.
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
	readBuf = buf.NewSize(16)
	_, err = conn.ReadPacket(readBuf)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	readBuf.Release()

	// Close returns closed error.
	require.NoError(t, conn.Close())
	readBuf = buf.NewSize(16)
	_, err = conn.ReadPacket(readBuf)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	readBuf.Release()
}
