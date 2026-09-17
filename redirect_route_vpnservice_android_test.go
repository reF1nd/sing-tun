package tun

import (
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"

	"golang.org/x/sys/unix"
)

const (
	vpnServiceTestLocalNetworkTable = "97"
	vpnServiceTestCellularTable     = "1020"
	vpnServiceTestWiFiTable         = "1030"
	vpnServiceTestHotspotTable      = "1085"
	vpnServiceTestClient            = "10.65.121.68"
	vpnServiceTestRemote            = "1.1.1.1"
	vpnServiceTestOutputMark        = "0x200000"
	vpnServiceTestProtectedOutMark  = "0x220000"
	vpnServiceTestResetMark         = "0x600000"
	vpnServiceTestMarkMask          = "0x600000"
)

// Run on Linux with SING_TUN_TEST_IPTABLES=1 and CAP_SYS_ADMIN/CAP_NET_ADMIN,
// using a binary built with GOOS=android CGO_ENABLED=0 go test -c and
// /system/bin/linker64 linked to the host's dynamic loader.
// Each case runs in its own network namespace, leaving host rules untouched.
func TestAndroidVPNServiceLocalNetworkRoutes(t *testing.T) {
	if os.Getenv("SING_TUN_TEST_IPTABLES") != "1" {
		t.Skip("requires iproute2 and network namespace privileges")
	}
	if scenario := os.Getenv("SING_TUN_TEST_IPTABLES_CASE"); scenario != "" {
		testAndroidVPNServiceLocalNetworkRoutes(t, scenario)
		return
	}
	for _, scenario := range []string{"hotspot-first", "hotspot-later", "hotspot-explicit-local-netid", "default-network-change", "shared-table", "stale-rules", "bypass-route", "bypass-stale-protection"} {
		t.Run(scenario, func(t *testing.T) {
			command := exec.Command(os.Args[0], "-test.run=^TestAndroidVPNServiceLocalNetworkRoutes$", "-test.v")
			command.Env = append(os.Environ(), "SING_TUN_TEST_IPTABLES_CASE="+scenario)
			command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("isolated route test: %v\n%s", err, output)
			}
		})
	}
}

type vpnServiceRouteTest struct {
	t *testing.T
	r *autoRedirect
}

func (s *vpnServiceRouteTest) ip(args ...string) string {
	s.t.Helper()
	output, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		s.t.Fatalf("ip %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

func (s *vpnServiceRouteTest) setup() {
	s.t.Helper()
	s.ip("link", "set", "lo", "up")
	for _, name := range []string{"tun0", "rmnet0", "wlan0", "wlan2"} {
		s.ip("link", "add", name, "type", "dummy")
		s.ip("link", "set", name, "up")
	}
	s.ip("addr", "add", "172.18.0.1/30", "dev", "tun0")
	s.ip("addr", "add", "10.83.209.179/29", "dev", "rmnet0")
	s.ip("addr", "add", "192.168.50.2/24", "dev", "wlan0")
	s.ip("addr", "add", "10.65.121.63/24", "dev", "wlan2")
	tunLink, err := netlink.LinkByName("tun0")
	if err != nil {
		s.t.Fatal(err)
	}
	tunTable := strconv.Itoa(tunLink.Attrs().Index + androidRouteTableOffsetFromIndex)
	s.ip("route", "add", "0.0.0.0/1", "dev", "tun0", "table", tunTable)
	s.ip("route", "add", "128.0.0.0/1", "dev", "tun0", "table", tunTable)
	s.ip("route", "add", "default", "via", "10.83.209.180", "dev", "rmnet0", "table", vpnServiceTestCellularTable)
	s.ip("route", "add", "default", "via", "192.168.50.1", "dev", "wlan0", "table", vpnServiceTestWiFiTable)
	s.ip("rule", "add", "pref", "12000", "iif", "tun0", "lookup", vpnServiceTestLocalNetworkTable)
	s.ip("rule", "add", "pref", "13000", "fwmark", "0x0/0x20000", "iif", "lo", "uidrange", "0-99999", "lookup", tunTable)
	s.ip("rule", "add", "pref", "20000", "fwmark", "0x0/0x10000", "lookup", vpnServiceTestLocalNetworkTable)
	s.ip("rule", "add", "pref", "31000", "fwmark", "0x0/0xffff", "iif", "lo", "lookup", vpnServiceTestCellularTable)
	s.r = &autoRedirect{
		tunOptions: &Options{
			Name:                   "tun0",
			Inet4Address:           []netip.Prefix{netip.MustParsePrefix("172.18.0.1/30")},
			AutoRedirectInputMark:  DefaultAutoRedirectInputMarkAndroid,
			AutoRedirectOutputMark: DefaultAutoRedirectOutputMarkAndroid,
			AutoRedirectResetMark:  DefaultAutoRedirectResetMarkAndroid,
		},
		logger:     logger.NOP(),
		enableIPv4: true,
	}
	s.r.configureMarks(false)
}

func (s *vpnServiceRouteTest) hotspot(action string) {
	s.t.Helper()
	s.ip("route", action, "10.65.121.0/24", "dev", "wlan2", "table", vpnServiceTestHotspotTable)
	s.ip("rule", action, "pref", "20000", "fwmark", "0x0/0x10000", "lookup", vpnServiceTestHotspotTable)
}

func (s *vpnServiceRouteTest) update() {
	s.t.Helper()
	err := s.r.updateAndroidVPNServiceRules()
	if err != nil {
		s.t.Fatal(err)
	}
}

func (s *vpnServiceRouteTest) expectDevice(destination string, mark string, device string) {
	s.t.Helper()
	args := []string{"route", "get", destination}
	if mark != "" {
		args = append(args, "mark", mark)
	}
	output := s.ip(args...)
	if !strings.Contains(output, " dev "+device+" ") {
		s.t.Fatalf("%s with mark %q: expected dev %s, got %s\nrules:\n%s", destination, mark, device, output, s.ip("rule", "show"))
	}
}

func (s *vpnServiceRouteTest) serviceRules() []string {
	s.t.Helper()
	var rules []string
	for line := range strings.SplitSeq(s.ip("rule", "show"), "\n") {
		if strings.HasPrefix(line, "8999:") || strings.HasPrefix(line, "9000:") || strings.HasPrefix(line, "9001:") {
			rules = append(rules, line)
		}
	}
	return rules
}

func testAndroidVPNServiceLocalNetworkRoutes(t *testing.T, scenario string) {
	s := &vpnServiceRouteTest{t: t}
	s.setup()
	switch scenario {
	case "hotspot-first":
		s.hotspot("add")
		if err := s.r.setupAndroidVPNServiceRules(); err != nil {
			t.Fatal(err)
		}
		s.expectDevice(vpnServiceTestClient, vpnServiceTestOutputMark, "wlan2")
		s.expectDevice(vpnServiceTestClient, vpnServiceTestProtectedOutMark, "wlan2")
		s.expectDevice(vpnServiceTestClient, vpnServiceTestResetMark, "wlan2")
		s.expectDevice(vpnServiceTestRemote, vpnServiceTestOutputMark, "rmnet0")
		s.r.cleanupAndroidVPNServiceRules()
		if rules := s.serviceRules(); len(rules) != 0 {
			t.Fatalf("rules left after cleanup: %q", rules)
		}
	case "hotspot-later":
		if err := s.r.setupAndroidVPNServiceRules(); err != nil {
			t.Fatal(err)
		}
		s.expectDevice(vpnServiceTestRemote, vpnServiceTestOutputMark, "rmnet0")
		s.hotspot("add")
		s.update()
		s.expectDevice(vpnServiceTestClient, vpnServiceTestOutputMark, "wlan2")
		s.expectDevice(vpnServiceTestClient, vpnServiceTestProtectedOutMark, "wlan2")
		s.expectDevice(vpnServiceTestClient, vpnServiceTestResetMark, "wlan2")
		s.expectDevice(vpnServiceTestRemote, vpnServiceTestOutputMark, "rmnet0")
		rules := s.serviceRules()
		s.update()
		if repeated := s.serviceRules(); strings.Join(repeated, "\n") != strings.Join(rules, "\n") {
			t.Fatalf("repeated update changed rules:\n%q\n%q", rules, repeated)
		}
		s.hotspot("del")
		s.update()
		for _, rule := range s.serviceRules() {
			if strings.Contains(rule, "lookup "+vpnServiceTestHotspotTable) {
				t.Fatalf("hotspot rule left after the network went away: %q", rule)
			}
		}
		s.expectDevice(vpnServiceTestRemote, vpnServiceTestOutputMark, "rmnet0")
		s.r.cleanupAndroidVPNServiceRules()
		if rules = s.serviceRules(); len(rules) != 0 {
			t.Fatalf("rules left after cleanup: %q", rules)
		}
	case "hotspot-explicit-local-netid":
		// Verify upstream LOCAL_NET_ID (0x10063/0x1ffff) discovery works without
		// a priority-20000 rule, including late hotspot enablement at P before P+1.
		s.ip("rule", "del", "pref", "20000", "fwmark", "0x0/0x10000", "lookup", vpnServiceTestLocalNetworkTable)
		s.ip("rule", "add", "pref", "13000", "fwmark", "0x10063/0x1ffff", "lookup", vpnServiceTestLocalNetworkTable)
		if err := s.r.setupAndroidVPNServiceRules(); err != nil {
			t.Fatal(err)
		}
		s.expectDevice(vpnServiceTestRemote, vpnServiceTestOutputMark, "rmnet0")
		s.ip("route", "add", "10.65.121.0/24", "dev", "wlan2", "table", vpnServiceTestHotspotTable)
		s.ip("rule", "add", "pref", "13000", "fwmark", "0x10063/0x1ffff", "lookup", vpnServiceTestHotspotTable)
		s.update()
		s.expectDevice(vpnServiceTestClient, vpnServiceTestOutputMark, "wlan2")
		s.expectDevice(vpnServiceTestClient, vpnServiceTestProtectedOutMark, "wlan2")
		s.expectDevice(vpnServiceTestClient, vpnServiceTestResetMark, "wlan2")
		s.expectDevice(vpnServiceTestRemote, vpnServiceTestOutputMark, "rmnet0")
		s.r.cleanupAndroidVPNServiceRules()
		if rules := s.serviceRules(); len(rules) != 0 {
			t.Fatalf("rules left after cleanup: %q", rules)
		}
	case "default-network-change":
		// Pre-install a third-party rule with uidrange shadowing the cellular output rule (at P+1 = 9001)
		// so the first network switch defers deletion, then verify removing the shadowing
		// rule allows the next update to clean up the stale cellular rule and switch to Wi-Fi.
		s.ip("rule", "add", "pref", "9001", "fwmark", vpnServiceTestOutputMark+"/"+vpnServiceTestMarkMask, "iif", "lo", "uidrange", "1000-1000", "lookup", vpnServiceTestCellularTable)
		if err := s.r.setupAndroidVPNServiceRules(); err != nil {
			t.Fatal(err)
		}
		s.hotspot("add")
		s.update()
		s.ip("rule", "del", "pref", "31000", "fwmark", "0x0/0xffff", "iif", "lo", "lookup", vpnServiceTestCellularTable)
		s.ip("rule", "add", "pref", "31000", "fwmark", "0x0/0xffff", "iif", "lo", "lookup", vpnServiceTestWiFiTable)
		s.update()
		keptUIDRule := false
		for _, rule := range s.serviceRules() {
			if strings.Contains(rule, "uidrange 1000-1000") && strings.Contains(rule, "lookup "+vpnServiceTestCellularTable) {
				keptUIDRule = true
			}
		}
		if !keptUIDRule {
			t.Fatalf("shadowing third-party uidrange rule was deleted during network switch:\n%q", s.serviceRules())
		}
		s.ip("rule", "del", "pref", "9001", "fwmark", vpnServiceTestOutputMark+"/"+vpnServiceTestMarkMask, "iif", "lo", "uidrange", "1000-1000", "lookup", vpnServiceTestCellularTable)
		s.update()
		for _, rule := range s.serviceRules() {
			if strings.Contains(rule, "lookup "+vpnServiceTestCellularTable) {
				t.Fatalf("stale cellular output rule was not retried after shadowing cleared: %q", rule)
			}
		}
		s.expectDevice(vpnServiceTestClient, vpnServiceTestOutputMark, "wlan2")
		s.expectDevice(vpnServiceTestRemote, vpnServiceTestOutputMark, "wlan0")
		s.r.cleanupAndroidVPNServiceRules()
	case "shared-table":
		s.ip("route", "add", "10.65.121.0/24", "dev", "wlan2", "table", vpnServiceTestLocalNetworkTable)
		if err := s.r.setupAndroidVPNServiceRules(); err != nil {
			t.Fatal(err)
		}
		s.expectDevice(vpnServiceTestClient, vpnServiceTestOutputMark, "wlan2")
		s.expectDevice(vpnServiceTestClient, vpnServiceTestProtectedOutMark, "wlan2")
		s.expectDevice(vpnServiceTestClient, vpnServiceTestResetMark, "wlan2")
		s.expectDevice(vpnServiceTestRemote, vpnServiceTestOutputMark, "rmnet0")
		s.r.cleanupAndroidVPNServiceRules()
	case "stale-rules":
		// Left by a process that died with other networks available, or by
		// older builds that installed v1 (0x04000000/0x08000000/0x10000000 with
		// mask 0x1c000000) or v2 (0x04000000/0x08000000/0x00800000 with mask
		// 0x0c800000) rules. Unrelated rules using the same mark/mask with
		// different scoping or extra selectors (including same-table earlier
		// rules that kernel RTM_DELRULE would match first) must be preserved.
		s.ip("rule", "add", "pref", "8999", "fwmark", vpnServiceTestOutputMark+"/"+vpnServiceTestMarkMask, "iif", "lo", "lookup", vpnServiceTestHotspotTable)
		s.ip("rule", "add", "pref", "9000", "fwmark", vpnServiceTestOutputMark+"/"+vpnServiceTestMarkMask, "iif", "lo", "lookup", vpnServiceTestWiFiTable)
		s.ip("rule", "add", "pref", "9001", "fwmark", vpnServiceTestOutputMark+"/"+vpnServiceTestMarkMask, "iif", "lo", "lookup", vpnServiceTestWiFiTable)
		s.ip("rule", "add", "pref", "9001", "from", "10.1.3.0/24", "fwmark", vpnServiceTestOutputMark+"/"+vpnServiceTestMarkMask, "iif", "lo", "lookup", "1241")
		s.ip("rule", "add", "pref", "9000", "from", "10.1.2.0/24", "fwmark", vpnServiceTestOutputMark+"/"+vpnServiceTestMarkMask, "iif", "lo", "lookup", "1237")
		s.ip("rule", "add", "pref", "8999", "fwmark", "0x8000000/0x1c000000", "iif", "lo", "lookup", vpnServiceTestHotspotTable)
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x8000000/0x1c000000", "iif", "lo", "lookup", vpnServiceTestWiFiTable)
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x4000000/0x1c000000", "lookup", vpnServiceTestHotspotTable)
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x10000000/0x1c000000", "iif", "lo", "lookup", "1234")
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x10000000/0x1c000000", "lookup", vpnServiceTestHotspotTable)
		// Same-table shadowing case: unrelated iif lo rule (normal and inverted) placed before a legacy no-iif rule.
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x10000000/0x1c000000", "iif", "lo", "lookup", "1236")
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x10000000/0x1c000000", "lookup", "1236")
		s.ip("rule", "add", "pref", "9000", "not", "fwmark", "0x10000000/0x1c000000", "iif", "lo", "lookup", "1239")
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x10000000/0x1c000000", "lookup", "1239")
		// Unrelated mask using the same output mark value must be preserved, while a prior TPROXY-enabled mask (0xe00000) is cleaned.
		s.ip("rule", "add", "pref", "8999", "fwmark", "0x200000/0x200000", "iif", "lo", "lookup", "1240")
		s.ip("rule", "add", "pref", "8999", "fwmark", "0x200000/0xe00000", "iif", "lo", "lookup", vpnServiceTestHotspotTable)
		// Same-table shadowing on the live tun table across Start -> Close: pre-existing iif lo rule with current input mark/mask.
		tunLink, err := netlink.LinkByName("tun0")
		if err != nil {
			t.Fatal(err)
		}
		tunTable := strconv.Itoa(tunLink.Attrs().Index + androidRouteTableOffsetFromIndex)
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x400000/"+vpnServiceTestMarkMask, "iif", "lo", "lookup", tunTable)
		s.ip("rule", "add", "pref", "8999", "fwmark", "0x8000000/0xc800000", "iif", "lo", "lookup", vpnServiceTestHotspotTable)
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x8000000/0xc800000", "iif", "lo", "lookup", vpnServiceTestWiFiTable)
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x4000000/0xc800000", "lookup", vpnServiceTestHotspotTable)
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x800000/0xc800000", "lookup", vpnServiceTestHotspotTable)
		s.ip("rule", "add", "pref", "9000", "fwmark", "0x8000000/0xc800000", "lookup", "1235")
		// IPv6 legacy v1 and v2 input/reset rules plus an unrelated IPv6 rule with a source prefix.
		s.ip("-6", "rule", "add", "pref", "9000", "fwmark", "0x4000000/0x1c000000", "lookup", vpnServiceTestHotspotTable)
		s.ip("-6", "rule", "add", "pref", "9000", "fwmark", "0x10000000/0x1c000000", "lookup", vpnServiceTestHotspotTable)
		s.ip("-6", "rule", "add", "pref", "9000", "fwmark", "0x4000000/0xc800000", "lookup", vpnServiceTestHotspotTable)
		s.ip("-6", "rule", "add", "pref", "9000", "fwmark", "0x800000/0xc800000", "lookup", vpnServiceTestHotspotTable)
		s.ip("-6", "rule", "add", "pref", "9000", "from", "2001:db8:1::/48", "fwmark", "0x800000/0xc800000", "lookup", "1238")
		if err := s.r.setupAndroidVPNServiceRules(); err != nil {
			t.Fatal(err)
		}
		keptUnrelated1234 := false
		keptUnrelated1235 := false
		keptShadowed1236 := false
		keptUnrelated1237 := false
		keptInverted1239 := false
		keptMaskMismatch1240 := false
		keptUnrelated1241 := false
		keptTunTableShadow := false
		for _, rule := range s.serviceRules() {
			if strings.Contains(rule, "lookup 1234") {
				keptUnrelated1234 = true
				continue
			}
			if strings.Contains(rule, "lookup 1235") {
				keptUnrelated1235 = true
				continue
			}
			if strings.Contains(rule, "lookup 1236") {
				if strings.Contains(rule, "iif lo") {
					keptShadowed1236 = true
				}
				continue
			}
			if strings.Contains(rule, "lookup 1237") {
				keptUnrelated1237 = true
				continue
			}
			if strings.Contains(rule, "lookup 1239") {
				if strings.Contains(rule, "not") && strings.Contains(rule, "iif lo") {
					keptInverted1239 = true
				}
				continue
			}
			if strings.Contains(rule, "lookup 1240") {
				keptMaskMismatch1240 = true
				continue
			}
			if strings.Contains(rule, "lookup 1241") {
				keptUnrelated1241 = true
				continue
			}
			if strings.Contains(rule, "lookup "+tunTable) && strings.Contains(rule, "iif lo") {
				keptTunTableShadow = true
				continue
			}
			if strings.Contains(rule, "lookup "+vpnServiceTestHotspotTable) ||
				strings.Contains(rule, "lookup "+vpnServiceTestWiFiTable) ||
				strings.Contains(rule, "0x1c000000") ||
				strings.Contains(rule, "0xc800000") {
				t.Fatalf("stale rule left after setup: %q", rule)
			}
		}
		if !keptUnrelated1234 || !keptUnrelated1235 || !keptShadowed1236 || !keptUnrelated1237 || !keptInverted1239 || !keptMaskMismatch1240 || !keptUnrelated1241 || !keptTunTableShadow {
			t.Fatalf("unrelated rule was deleted (1234=%v 1235=%v 1236=%v 1237=%v 1239=%v 1240=%v 1241=%v tunShadow=%v):\n%q", keptUnrelated1234, keptUnrelated1235, keptShadowed1236, keptUnrelated1237, keptInverted1239, keptMaskMismatch1240, keptUnrelated1241, keptTunTableShadow, s.serviceRules())
		}
		ipv6Rules := s.ip("-6", "rule", "show")
		if strings.Contains(ipv6Rules, "lookup "+vpnServiceTestHotspotTable) {
			t.Fatalf("stale IPv6 legacy VpnService rule left after setup:\n%s", ipv6Rules)
		}
		if !strings.Contains(ipv6Rules, "lookup 1238") {
			t.Fatalf("unrelated IPv6 rule 1238 was deleted:\n%s", ipv6Rules)
		}
		// Verify legacy IPv6 TPROXY cleanup still runs when TPROXY is disabled
		// (IPv4-only setup) and never flushes unrelated IPv4/IPv6 routes or
		// deletes rules with extra selectors or without a local ::/0 dev lo route.
		s.r.interfaceFinder = control.NewDefaultInterfaceFinder()
		s.ip("-6", "route", "add", "local", "::/0", "dev", "lo", "table", "2091")
		s.ip("route", "add", "198.51.100.0/24", "dev", "wlan0", "table", "2091")
		s.ip("-6", "route", "add", "2001:db8:cafe::/64", "dev", "wlan0", "table", "2091")
		s.ip("-6", "rule", "add", "pref", "1", "fwmark", "0xc000000/0x1c000000", "lookup", "2091")
		s.ip("-6", "route", "add", "local", "::/0", "dev", "lo", "table", "2092")
		s.ip("-6", "rule", "add", "pref", "1", "fwmark", "0xc000000/0xc800000", "lookup", "2092")
		s.ip("-6", "route", "add", "local", "::/0", "dev", "lo", "table", "2093")
		s.ip("-6", "rule", "add", "pref", "1", "from", "2001:db8:2::/48", "fwmark", "0xc000000/0xc800000", "lookup", "2093")
		s.ip("-6", "route", "add", "2001:db8:beef::/64", "dev", "wlan0", "table", "2094")
		s.ip("-6", "rule", "add", "pref", "1", "fwmark", "0xc000000/0xc800000", "lookup", "2094")
		if err := s.r.setupRedirectRoutes(routeAddresses{}); err != nil {
			t.Fatal(err)
		}
		s.r.cleanupRedirectRoutes()
		ipv6RulesAfterTProxy := s.ip("-6", "rule", "show")
		if strings.Contains(ipv6RulesAfterTProxy, "lookup 2091") || strings.Contains(ipv6RulesAfterTProxy, "lookup 2092") {
			t.Fatalf("legacy v1/v2 TPROXY rules survived IPv4-only setupRedirectRoutes:\n%s", ipv6RulesAfterTProxy)
		}
		if !strings.Contains(ipv6RulesAfterTProxy, "lookup 2093") || !strings.Contains(ipv6RulesAfterTProxy, "lookup 2094") {
			t.Fatalf("unrelated pref 1 IPv6 rule was deleted:\n%s", ipv6RulesAfterTProxy)
		}
		if v4Routes := s.ip("route", "show", "table", "2091"); !strings.Contains(v4Routes, "198.51.100.0/24") {
			t.Fatalf("unrelated IPv4 route in table 2091 was flushed:\n%s", v4Routes)
		}
		v6Routes2091 := s.ip("-6", "route", "show", "table", "2091")
		if strings.Contains(v6Routes2091, "local default") || strings.Contains(v6Routes2091, "local ::/0") {
			t.Fatalf("legacy local ::/0 route left in table 2091:\n%s", v6Routes2091)
		}
		if !strings.Contains(v6Routes2091, "2001:db8:cafe::/64") {
			t.Fatalf("unrelated IPv6 route in table 2091 was flushed:\n%s", v6Routes2091)
		}
		s.r.cleanupAndroidVPNServiceRules()
		keptTunShadowAfterClose := false
		for _, rule := range s.serviceRules() {
			if strings.Contains(rule, "lookup "+tunTable) && strings.Contains(rule, "iif lo") {
				keptTunShadowAfterClose = true
			}
		}
		if !keptTunShadowAfterClose {
			t.Fatalf("third-party iif lo rule on tun table %s was deleted on Close:\n%q", tunTable, s.serviceRules())
		}
		s.ip("rule", "del", "pref", "9000", "fwmark", "0x10000000/0x1c000000", "iif", "lo", "lookup", "1234")
		s.ip("rule", "del", "pref", "9000", "fwmark", "0x8000000/0xc800000", "lookup", "1235")
		s.ip("rule", "del", "pref", "9000", "fwmark", "0x10000000/0x1c000000", "iif", "lo", "lookup", "1236")
		s.ip("rule", "del", "pref", "9000", "fwmark", "0x10000000/0x1c000000", "lookup", "1236")
		s.ip("rule", "del", "pref", "9000", "from", "10.1.2.0/24", "fwmark", vpnServiceTestOutputMark+"/"+vpnServiceTestMarkMask, "iif", "lo", "lookup", "1237")
		s.ip("rule", "del", "pref", "9000", "not", "fwmark", "0x10000000/0x1c000000", "iif", "lo", "lookup", "1239")
		s.ip("rule", "del", "pref", "9000", "fwmark", "0x10000000/0x1c000000", "lookup", "1239")
		s.ip("rule", "del", "pref", "8999", "fwmark", "0x200000/0x200000", "iif", "lo", "lookup", "1240")
		s.ip("rule", "del", "pref", "9001", "from", "10.1.3.0/24", "fwmark", vpnServiceTestOutputMark+"/"+vpnServiceTestMarkMask, "iif", "lo", "lookup", "1241")
		s.ip("rule", "del", "pref", "9000", "fwmark", "0x400000/"+vpnServiceTestMarkMask, "iif", "lo", "lookup", tunTable)
		s.ip("rule", "del", "pref", "9000", "fwmark", "0x400000/"+vpnServiceTestMarkMask, "lookup", tunTable)
		s.ip("-6", "rule", "del", "pref", "9000", "from", "2001:db8:1::/48", "fwmark", "0x800000/0xc800000", "lookup", "1238")
		if rules := s.serviceRules(); len(rules) != 0 {
			t.Fatalf("rules left after cleanup: %q", rules)
		}
	case "bypass-route":
		s.r.routeAddressSet = func() ([]netip.Prefix, []netip.Prefix, error) {
			return nil, []netip.Prefix{netip.MustParsePrefix("10.65.121.0/24"), netip.MustParsePrefix(vpnServiceTestRemote + "/32")}, nil
		}
		if err := s.r.setupAndroidVPNServiceRules(); err != nil {
			t.Fatal(err)
		}
		addresses, err := s.r.loadRouteAddressSets()
		if err != nil {
			t.Fatal(err)
		}
		s.r.setupBypassRoute(addresses)
		if !s.r.bypassRouteActive {
			t.Fatal("bypass route is not active")
		}
		s.expectDevice(vpnServiceTestRemote, "", "rmnet0")
		s.hotspot("add")
		if err := s.r.updateBypassRoute(); err != nil {
			t.Fatal(err)
		}
		s.expectDevice(vpnServiceTestClient, "", "wlan2")
		s.expectDevice(vpnServiceTestRemote, "", "rmnet0")
		s.r.cleanupBypassRoute()
		s.r.cleanupAndroidVPNServiceRules()
	case "bypass-stale-protection":
		// Verify setupBypassRoute cleans genuine stale bypass rules at P/P+1/P+2
		// while preserving unrelated zero-mark rules with masks or extra selectors
		// (both at default 9002 and when custom P=19998 lands P+2 on netd's 20000 hotspot rule)
		// and skipping stale rules whose table is shared by another rule (earlier, later,
		// or at another priority such as netd's pref 31000 default network table).
		s.ip("route", "add", "198.51.100.0/24", "dev", "wlan0", "table", "2050")
		s.ip("rule", "add", "pref", "9000", "lookup", "2050")
		s.ip("route", "add", "198.51.100.0/24", "dev", "wlan0", "table", "2051")
		s.ip("rule", "add", "pref", "9001", "lookup", "2051")
		s.ip("route", "add", "198.51.100.0/24", "dev", "wlan0", "table", "2052")
		s.ip("rule", "add", "pref", "9002", "not", "dport", "53", "lookup", "2052")
		s.ip("route", "add", "198.51.100.0/24", "dev", "wlan0", "table", "2053")
		s.ip("rule", "add", "pref", "9002", "from", "10.9.0.0/24", "lookup", "2053")
		s.ip("route", "add", "198.51.100.0/24", "dev", "wlan0", "table", "2054")
		s.ip("rule", "add", "pref", "9002", "fwmark", "0x0/0x10000", "lookup", "2054")
		s.ip("route", "add", "198.51.100.0/24", "dev", "wlan0", "table", "2056")
		s.ip("rule", "add", "pref", "9002", "from", "10.9.1.0/24", "lookup", "2056")
		s.ip("rule", "add", "pref", "9002", "not", "dport", "53", "lookup", "2056")
		s.ip("route", "add", "198.51.100.0/24", "dev", "wlan0", "table", "2057")
		s.ip("rule", "add", "pref", "9002", "not", "dport", "53", "lookup", "2057")
		s.ip("rule", "add", "pref", "9002", "from", "10.9.2.0/24", "lookup", "2057")
		s.ip("rule", "add", "pref", "9002", "lookup", vpnServiceTestCellularTable)
		s.r.routeAddressSet = func() ([]netip.Prefix, []netip.Prefix, error) {
			return nil, []netip.Prefix{netip.MustParsePrefix(vpnServiceTestRemote + "/32")}, nil
		}
		if err := s.r.setupAndroidVPNServiceRules(); err != nil {
			t.Fatal(err)
		}
		addresses, err := s.r.loadRouteAddressSets()
		if err != nil {
			t.Fatal(err)
		}
		s.r.setupBypassRoute(addresses)
		rulesAfterDefault := s.ip("rule", "show")
		if strings.Contains(rulesAfterDefault, "lookup 2050") || strings.Contains(rulesAfterDefault, "lookup 2051") || strings.Contains(rulesAfterDefault, "lookup 2052") {
			t.Fatalf("stale bypass rules survived setupBypassRoute:\n%s", rulesAfterDefault)
		}
		for _, table := range []string{"2050", "2051", "2052"} {
			if routes := s.ip("route", "show", "table", table); strings.TrimSpace(routes) != "" {
				t.Fatalf("stale bypass table %s was not flushed:\n%s", table, routes)
			}
		}
		if !strings.Contains(rulesAfterDefault, "lookup 2053") ||
			!strings.Contains(rulesAfterDefault, "lookup 2054") ||
			!strings.Contains(rulesAfterDefault, "from 10.9.1.0/24 lookup 2056") ||
			!strings.Contains(rulesAfterDefault, "from 10.9.2.0/24 lookup 2057") ||
			!strings.Contains(rulesAfterDefault, "not from all dport 53 lookup 2057") ||
			!strings.Contains(rulesAfterDefault, "9002:\tfrom all lookup "+vpnServiceTestCellularTable) {
			t.Fatalf("unrelated or shared-table pref 9002 rule was deleted by setupBypassRoute:\n%s", rulesAfterDefault)
		}
		for _, table := range []string{"2053", "2054", "2056", "2057"} {
			if !strings.Contains(s.ip("route", "show", "table", table), "198.51.100.0/24") {
				t.Fatalf("unrelated or shared table %s route was flushed by setupBypassRoute", table)
			}
		}
		if !strings.Contains(s.ip("route", "show", "table", vpnServiceTestCellularTable), "default") {
			t.Fatalf("cross-priority default network table %s was flushed by setupBypassRoute", vpnServiceTestCellularTable)
		}
		s.ip("rule", "del", "pref", "9002", "lookup", vpnServiceTestCellularTable)
		s.r.cleanupBypassRoute()
		s.r.cleanupAndroidVPNServiceRules()

		// Now test custom IPRoute2RuleIndex=19998 where P+2 == 20000 (netd local network priority).
		s.hotspot("add")
		s.ip("route", "add", "198.51.100.0/24", "dev", "wlan0", "table", "2055")
		s.ip("rule", "add", "pref", "20000", "fwmark", "0x0/0x10000", "lookup", "2055")
		s.r.tunOptions.IPRoute2RuleIndex = 19998
		if err := s.r.setupAndroidVPNServiceRules(); err != nil {
			t.Fatal(err)
		}
		s.r.setupBypassRoute(addresses)
		rulesAfterCustom := s.ip("rule", "show")
		if !strings.Contains(rulesAfterCustom, "20000:\tfrom all fwmark 0/0x10000 lookup "+vpnServiceTestHotspotTable) {
			t.Fatalf("netd pref 20000 hotspot rule was deleted when P=19998:\n%s", rulesAfterCustom)
		}
		if !strings.Contains(rulesAfterCustom, "20000:\tfrom all fwmark 0/0x10000 lookup 2055") {
			t.Fatalf("pref 20000 masked rule with table > 255 was deleted when P=19998:\n%s", rulesAfterCustom)
		}
		if !strings.Contains(s.ip("route", "show", "table", vpnServiceTestHotspotTable), "10.65.121.0/24") {
			t.Fatalf("hotspot table %s was flushed when P=19998", vpnServiceTestHotspotTable)
		}
		if !strings.Contains(s.ip("route", "show", "table", "2055"), "198.51.100.0/24") {
			t.Fatalf("table 2055 was flushed when P=19998")
		}
		if !s.r.bypassRouteActive {
			t.Fatal("bypass route is not active when P=19998")
		}
		s.r.cleanupBypassRoute()
		s.r.cleanupAndroidVPNServiceRules()
		rulesAfterCleanup := s.ip("rule", "show")
		if !strings.Contains(rulesAfterCleanup, "20000:\tfrom all fwmark 0/0x10000 lookup "+vpnServiceTestHotspotTable) ||
			!strings.Contains(rulesAfterCleanup, "20000:\tfrom all fwmark 0/0x10000 lookup 2055") {
			t.Fatalf("pref 20000 rules were disturbed during cleanup:\n%s", rulesAfterCleanup)
		}
	default:
		t.Fatalf("unknown scenario %q", scenario)
	}
}

// Run on Linux with SING_TUN_TEST_IPTABLES=1 and CAP_SYS_ADMIN/CAP_NET_ADMIN,
// using a binary built with GOOS=android CGO_ENABLED=0 go test -c.
// Verifies that standalone IPv6 TCP TPROXY still completes the handshake and
// transfers data when an OEM rule appends CONNMARK 0x30000000/0x30000000 on
// wlan0 OUTPUT (as Xiaomi HyperOS tc_limiter_OUTPUT does).
func TestAndroidIPv6TProxyVendorConnmark(t *testing.T) {
	if os.Getenv("SING_TUN_TEST_IPTABLES") != "1" {
		t.Skip("requires ip6tables, iproute2 and network namespace privileges")
	}
	if os.Getenv("SING_TUN_TEST_IPTABLES_CASE") != "vendor-connmark" {
		command := exec.Command(os.Args[0], "-test.run=^TestAndroidIPv6TProxyVendorConnmark$", "-test.v")
		command.Env = append(os.Environ(), "SING_TUN_TEST_IPTABLES_CASE=vendor-connmark")
		command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("isolated TPROXY vendor connmark test: %v\n%s", err, output)
		}
		return
	}

	run := func(args ...string) {
		t.Helper()
		if output, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, output)
		}
	}

	peer := "sing-tun-test-vendor-connmark-" + strconv.Itoa(os.Getpid())
	run("ip", "netns", "add", peer)
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "delete", peer).Run()
	})
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "tun0", "type", "dummy")
	run("ip", "link", "set", "tun0", "up")
	run("ip", "link", "add", "wlan0", "type", "veth", "peer", "name", "peer0", "netns", peer)
	run("ip", "addr", "add", "2001:db8:cafe::1/64", "dev", "wlan0", "nodad")
	run("ip", "link", "set", "wlan0", "up")
	run("ip", "-n", peer, "addr", "add", "2001:db8:cafe::2/64", "dev", "peer0", "nodad")
	run("ip", "-n", peer, "link", "set", "peer0", "up")
	run("ip", "-6", "route", "add", "2001:db8:beef::/64", "via", "2001:db8:cafe::2", "dev", "wlan0")

	listenConfig := net.ListenConfig{
		Control: control.Append(func(network string, address string, conn syscall.RawConn) error {
			return control.Raw(conn, func(fd uintptr) error {
				return syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
			})
		}, control.RoutingMark(DefaultAutoRedirectOutputMarkAndroid)),
	}
	listener, err := listenConfig.Listen(t.Context(), "tcp6", "[::]:0")
	if err != nil {
		t.Fatalf("listen transparent tcp6: %v", err)
	}
	defer listener.Close()
	listenPort := listener.Addr().(*net.TCPAddr).Port

	redirect := &autoRedirect{
		tunOptions: &Options{
			Name:                   "tun0",
			Inet6Address:           []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
			AutoRedirectInputMark:  effectiveMark(0, DefaultAutoRedirectInputMark, DefaultAutoRedirectInputMarkAndroid),
			AutoRedirectOutputMark: effectiveMark(0, DefaultAutoRedirectOutputMark, DefaultAutoRedirectOutputMarkAndroid),
			AutoRedirectResetMark:  effectiveMark(0x10000000, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid),
		},
		logger:             logger.NOP(),
		enableIPv6:         true,
		tableName:          "tp-mark",
		customRedirectPort: listenPort,
		interfaceFinder:    control.NewDefaultInterfaceFinder(),
	}
	redirect.configureMarks(true)
	// Seed legacy v1 and v2 priority-1 IPv6 TPROXY rules with their local ::/0 routes
	// (plus an unrelated route in table 2099), AND a legacy v2 reset rule at priority 1
	// (0x800000/0xc800000 lookup 1085, colliding numerically with default Android TPROXY
	// mark 0x800000) whose hotspot table must NOT be flushed.
	run("ip", "-6", "route", "add", "local", "::/0", "dev", "lo", "table", "2098")
	run("ip", "-6", "rule", "add", "pref", "1", "fwmark", "0xc000000/0x1c000000", "lookup", "2098")
	run("ip", "-6", "route", "add", "local", "::/0", "dev", "lo", "table", "2099")
	run("ip", "-6", "route", "add", "2001:db8:feed::/64", "dev", "wlan0", "table", "2099")
	run("ip", "-6", "rule", "add", "pref", "1", "fwmark", "0xc000000/0xc800000", "lookup", "2099")
	run("ip", "route", "add", "10.65.121.0/24", "dev", "wlan0", "table", "1085")
	run("ip", "-6", "route", "add", "2001:db8:1085::/64", "dev", "wlan0", "table", "1085")
	run("ip", "-6", "rule", "add", "pref", "1", "fwmark", "0x800000/0xc800000", "lookup", "1085")
	localAddresses, err := redirect.findLocalAddresses()
	if err != nil {
		t.Fatal(err)
	}
	redirect.localAddresses = localAddresses
	if err = redirect.setupRedirectRoutes(routeAddresses{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(redirect.cleanupRedirectRoutes)
	if out, err := exec.Command("ip", "-6", "rule", "show").CombinedOutput(); err != nil {
		t.Fatalf("ip -6 rule show: %v\n%s", err, out)
	} else if strings.Contains(string(out), "0xc000000/0x1c000000") || strings.Contains(string(out), "0xc000000/0xc800000") {
		t.Fatalf("legacy v1/v2 TPROXY rule survived setupRedirectRoutes:\n%s", out)
	} else if !strings.Contains(string(out), "lookup 1085") {
		t.Fatalf("priority-1 v2 reset rule (0x800000/0xc800000 lookup 1085) was mistakenly deleted:\n%s", out)
	}
	if out, err := exec.Command("ip", "route", "show", "table", "1085").CombinedOutput(); err != nil {
		t.Fatalf("ip route show table 1085: %v\n%s", err, out)
	} else if !strings.Contains(string(out), "10.65.121.0/24") {
		t.Fatalf("hotspot IPv4 route in table 1085 was flushed:\n%s", out)
	}
	if out, err := exec.Command("ip", "-6", "route", "show", "table", "1085").CombinedOutput(); err != nil {
		t.Fatalf("ip -6 route show table 1085: %v\n%s", err, out)
	} else if !strings.Contains(string(out), "2001:db8:1085::/64") {
		t.Fatalf("hotspot IPv6 route in table 1085 was flushed:\n%s", out)
	}
	if out, err := exec.Command("ip", "-6", "route", "show", "table", "2099").CombinedOutput(); err != nil {
		t.Fatalf("ip -6 route show table 2099: %v\n%s", err, out)
	} else if !strings.Contains(string(out), "2001:db8:feed::/64") {
		t.Fatalf("unrelated IPv6 route in table 2099 was deleted:\n%s", out)
	}
	if err = redirect.setupIPTablesForFamily(&iptablesFamily{path: "ip6tables", isIPv6: true, tproxy: true}); err != nil {
		t.Fatal(err)
	}
	// Isolate TPROXY from NFQUEUE: without a running NFQUEUE listener,
	// --queue-bypass exits the mangle hook before output-tproxy runs.
	run("ip6tables", "-t", "mangle", "-D", "OUTPUT", "-j", "tp-mark-output-prematch")
	run("ip6tables", "-t", "mangle", "-D", "PREROUTING", "-j", "tp-mark-prerouting-prematch")
	// Simulate Xiaomi HyperOS tc_limiter_OUTPUT running after sing-box-output-tproxy.
	run("ip6tables", "-t", "mangle", "-A", "OUTPUT", "-o", "wlan0", "-j", "CONNMARK", "--set-xmark", "0x30000000/0x30000000")

	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4)
		if _, readErr := io.ReadFull(conn, buf); readErr != nil {
			serverErr <- readErr
			return
		}
		if string(buf) != "ping" {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		_, writeErr := conn.Write([]byte("pong"))
		serverErr <- writeErr
	}()

	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(t.Context(), "tcp6", "[2001:db8:beef::1]:443")
	if err != nil {
		mangleOut, _ := exec.Command("ip6tables", "-t", "mangle", "-L", "-v", "-n").CombinedOutput()
		ruleOut, _ := exec.Command("ip", "-6", "rule", "show").CombinedOutput()
		routeOut, _ := exec.Command("ip", "-6", "route", "show", "table", "all").CombinedOutput()
		t.Fatalf("dial ipv6 through TPROXY with vendor connmark: %v\nrules:\n%s\nroutes:\n%s\nmangle:\n%s", err, ruleOut, routeOut, mangleOut)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	reply := make([]byte, 4)
	if _, err = io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if string(reply) != "pong" {
		t.Fatalf("got reply %q, want %q", string(reply), "pong")
	}
	select {
	case err = <-serverErr:
		if err != nil {
			t.Fatalf("transparent listener error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for transparent listener")
	}
}
