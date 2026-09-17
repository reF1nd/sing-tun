package tun

import (
	"runtime"
	"testing"
)

func TestAutoRedirectDefaultMarks(t *testing.T) {
	t.Parallel()
	const xiaomiTCLimiterMask uint32 = 0x30000000
	if androidReservedMarkMask&0x10000000 == 0 {
		t.Fatalf("androidReservedMarkMask (0x%08x) must reserve bit 28 (0x10000000)", androidReservedMarkMask)
	}
	if androidReservedMarkMask&0x00800000 != 0 {
		t.Fatalf("androidReservedMarkMask (0x%08x) must not reserve bit 23 (0x00800000)", androidReservedMarkMask)
	}
	androidDefaultMask := uint32(DefaultAutoRedirectInputMarkAndroid | DefaultAutoRedirectOutputMarkAndroid | DefaultAutoRedirectResetMarkAndroid)
	if androidDefaultMask&androidReservedMarkMask != 0 {
		t.Fatalf("Android default mark mask 0x%08x overlaps androidReservedMarkMask 0x%08x", androidDefaultMask, androidReservedMarkMask)
	}
	if androidDefaultMask&xiaomiTCLimiterMask != 0 {
		t.Fatalf("Android default mark mask 0x%08x overlaps OEM tc_limiter mask 0x%08x", androidDefaultMask, xiaomiTCLimiterMask)
	}
	if runtime.GOOS == "android" {
		if got := effectiveMark(0, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid); got != DefaultAutoRedirectResetMarkAndroid {
			t.Fatalf("effectiveMark(0) = 0x%08x, want 0x%08x", got, DefaultAutoRedirectResetMarkAndroid)
		}
		if got := effectiveMark(0x10000000, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid); got != DefaultAutoRedirectResetMarkAndroid {
			t.Fatalf("effectiveMark(0x10000000) = 0x%08x, want 0x%08x", got, DefaultAutoRedirectResetMarkAndroid)
		}
		if got := effectiveMark(0x14000000, DefaultAutoRedirectInputMark, DefaultAutoRedirectInputMarkAndroid); got != DefaultAutoRedirectInputMarkAndroid {
			t.Fatalf("effectiveMark(0x14000000) = 0x%08x, want 0x%08x", got, DefaultAutoRedirectInputMarkAndroid)
		}
		if got := effectiveMark(0x00800000, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid); got != 0x00800000 {
			t.Fatalf("effectiveMark(0x00800000) = 0x%08x, want 0x00800000", got)
		}
	} else {
		if got := effectiveMark(0, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid); got != DefaultAutoRedirectResetMark {
			t.Fatalf("effectiveMark(0) = 0x%08x, want 0x%08x", got, DefaultAutoRedirectResetMark)
		}
		if got := effectiveMark(0x10000000, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid); got != 0x10000000 {
			t.Fatalf("effectiveMark(0x10000000) = 0x%08x, want 0x10000000", got)
		}
	}
}
