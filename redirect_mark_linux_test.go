//go:build linux

package tun

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/logger"
)

func TestValidateAutoRedirectMarks(t *testing.T) {
	t.Parallel()
	_, err := NewAutoRedirect(AutoRedirectOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		TunOptions: &Options{
			AutoRedirectInputMark:  effectiveMark(0, DefaultAutoRedirectInputMark, DefaultAutoRedirectInputMarkAndroid),
			AutoRedirectOutputMark: effectiveMark(0, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid),
			AutoRedirectResetMark:  effectiveMark(0x10000000, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid),
		},
	})
	if runtime.GOOS == "android" {
		if err == nil || !strings.Contains(err.Error(), "must be distinct") {
			t.Fatalf("expected colliding normalized Android marks to fail, got %v", err)
		}
	} else {
		_, err = NewAutoRedirect(AutoRedirectOptions{
			Context: context.Background(),
			Logger:  logger.NOP(),
			TunOptions: &Options{
				AutoRedirectInputMark:  DefaultAutoRedirectInputMark,
				AutoRedirectOutputMark: DefaultAutoRedirectResetMark,
				AutoRedirectResetMark:  DefaultAutoRedirectResetMark,
			},
		})
		if err == nil || !strings.Contains(err.Error(), "must be distinct") {
			t.Fatalf("expected colliding Linux marks to fail, got %v", err)
		}
	}
}

func TestAutoRedirectMarkMaskAndTunFlowMark(t *testing.T) {
	t.Parallel()
	r := &autoRedirect{
		tunOptions: &Options{
			AutoRedirectInputMark:  effectiveMark(0, DefaultAutoRedirectInputMark, DefaultAutoRedirectInputMarkAndroid),
			AutoRedirectOutputMark: effectiveMark(0, DefaultAutoRedirectOutputMark, DefaultAutoRedirectOutputMarkAndroid),
			AutoRedirectResetMark:  effectiveMark(0x10000000, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid),
		},
	}
	r.configureMarks(true)
	if runtime.GOOS == "android" {
		const vendorBits uint32 = 0x30000000
		if r.androidMarkMask&androidReservedMarkMask != 0 {
			t.Fatalf("androidMarkMask 0x%08x overlaps androidReservedMarkMask 0x%08x", r.androidMarkMask, androidReservedMarkMask)
		}
		if r.tproxyMark == 0 || r.tproxyMark&androidReservedMarkMask != 0 {
			t.Fatalf("derived Android tproxyMark 0x%08x is invalid or reserved", r.tproxyMark)
		}
		if r.ctMarkMask&vendorBits != 0 {
			t.Fatalf("ctMarkMask 0x%08x overlaps vendor bits 0x%08x", r.ctMarkMask, vendorBits)
		}
		// Simulate Xiaomi HyperOS tc_limiter_OUTPUT setting 0x30000000 into CONNMARK.
		if got := (vendorBits | r.tproxyMark) & r.ctMarkMask; got != r.tproxyMark {
			t.Fatalf("vendor-tagged tproxy connmark masked to 0x%08x, want 0x%08x", got, r.tproxyMark)
		}
		if got := (vendorBits | DefaultAutoRedirectOutputMarkAndroid) & r.ctMarkMask; got != DefaultAutoRedirectOutputMarkAndroid {
			t.Fatalf("vendor-tagged output connmark masked to 0x%08x, want 0x%08x", got, DefaultAutoRedirectOutputMarkAndroid)
		}
	} else {
		if r.tproxyMark == 0 {
			t.Fatal("expected derived Linux tproxyMark to be non-zero")
		}
		if r.ctMarkMask == 0 || r.tunFlowMark == 0 {
			t.Fatalf("expected non-zero Linux masks: ct=0x%08x tunFlow=0x%08x", r.ctMarkMask, r.tunFlowMark)
		}
	}
}
