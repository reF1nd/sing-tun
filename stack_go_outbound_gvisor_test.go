//go:build with_gvisor

package tun

import (
	"strings"
	"testing"

	"github.com/sagernet/sing/common/logger"
)

func TestGVisorRejectsOutboundOnly(t *testing.T) {
	t.Parallel()
	mem := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	t.Cleanup(func() { _ = mem.Close() })
	_, err := NewGVisor(StackOptions{
		Context:      t.Context(),
		Tun:          mem,
		TunOptions:   Options{MTU: 1500},
		Logger:       logger.NOP(),
		OutboundOnly: true,
	})
	if err == nil || !strings.Contains(err.Error(), "outbound-only") {
		t.Fatalf("expected NewGVisor outbound-only rejection error, got %v", err)
	}
}
