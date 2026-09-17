//go:build linux

package tun

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"

	"golang.org/x/sys/unix"
)

// Run with SING_TUN_TEST_IPTABLES=1 and CAP_SYS_ADMIN/CAP_NET_ADMIN.
// Verifies the combination of upstream forwarded TCP REPLY input-mark recovery
// in PREROUTING pre-match with fork Android/TPROXY mark layouts and rule order.
func TestIPTablesForwardedTCPReplyInputMark(t *testing.T) {
	if os.Getenv("SING_TUN_TEST_IPTABLES") != "1" {
		t.Skip("requires iptables, iproute2 and network namespace privileges")
	}
	if scenario := os.Getenv("SING_TUN_TEST_FWD_TCP_CASE"); scenario != "" {
		testIPTablesForwardedTCPReplyInputMark(t, scenario)
		return
	}
	for _, scenario := range []string{
		"rules-ipv4-standalone",
		"rules-ipv4-vpn-service",
		"rules-ipv6-tproxy-standalone",
		"rules-ipv6-tproxy-vpn-service",
		"datapath-ipv4",
	} {
		t.Run(scenario, func(t *testing.T) {
			command := exec.Command(os.Args[0], "-test.run=^TestIPTablesForwardedTCPReplyInputMark$", "-test.v")
			command.Env = append(os.Environ(), "SING_TUN_TEST_FWD_TCP_CASE="+scenario)
			command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("isolated forwarded TCP reply iptables test (%s): %v\n%s", scenario, err, output)
			}
		})
	}
}

func testIPTablesForwardedTCPReplyInputMark(t *testing.T, scenario string) {
	t.Helper()
	run := func(args ...string) string {
		t.Helper()
		output, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, output)
		}
		return string(output)
	}
	formatSavedMark := func(value uint32, mask uint32) string {
		if mask == ^uint32(0) {
			return iptablesHex(value)
		}
		return iptablesMark(value, mask)
	}

	inputMark := effectiveMark(0, DefaultAutoRedirectInputMark, DefaultAutoRedirectInputMarkAndroid)
	outputMark := effectiveMark(0, DefaultAutoRedirectOutputMark, DefaultAutoRedirectOutputMarkAndroid)
	resetMark := effectiveMark(0, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid)

	if scenario == "datapath-ipv4" {
		testIPTablesForwardedTCPReplyDataPath(t, run, inputMark, outputMark, resetMark)
		return
	}

	isIPv6 := strings.Contains(scenario, "ipv6")
	vpnService := strings.Contains(scenario, "vpn-service")
	tool := "iptables"
	if isIPv6 {
		tool = "ip6tables"
	}
	toolPath, err := exec.LookPath(tool)
	if err != nil {
		t.Fatalf("lookup %s: %v", tool, err)
	}

	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "tun0", "type", "dummy")
	run("ip", "link", "set", "tun0", "up")

	options := &Options{
		Name:                   "tun0",
		AutoRedirectInputMark:  inputMark,
		AutoRedirectOutputMark: outputMark,
		AutoRedirectResetMark:  resetMark,
		AutoRedirectNFQueue:    100,
	}
	if isIPv6 {
		options.Inet6Address = []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")}
	} else {
		options.Inet4Address = []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")}
	}
	redirect := &autoRedirect{
		tunOptions:         options,
		logger:             logger.NOP(),
		enableIPv4:         !isIPv6,
		enableIPv6:         isIPv6,
		androidVPNService:  vpnService,
		tableName:          "fwd-test",
		customRedirectPort: 12345,
		interfaceFinder:    control.NewDefaultInterfaceFinder(),
	}
	redirect.configureMarks(isIPv6)
	localAddresses, err := redirect.findLocalAddresses()
	if err != nil {
		t.Fatalf("findLocalAddresses: %v", err)
	}
	redirect.localAddresses = localAddresses
	if err = redirect.setupIPTablesForFamily(&iptablesFamily{path: toolPath, isIPv6: isIPv6, tproxy: isIPv6}); err != nil {
		t.Fatalf("setupIPTablesForFamily: %v", err)
	}

	prematchRules := run(toolPath, "-t", "mangle", "-S", redirect.tableName+"-prerouting-prematch")
	tunFlowSet := iptablesMark(redirect.tunFlowMark, redirect.ctMarkMask)
	tunFlowMatch := formatSavedMark(redirect.tunFlowMark, redirect.ctMarkMask)
	inputSet := iptablesMark(inputMark, redirect.packetMarkMask(inputMark))

	idxLo := strings.Index(prematchRules, "-i lo -j RETURN")
	idxMarkOrig := strings.Index(prematchRules, "-i tun0 -m conntrack --ctdir ORIGINAL -j CONNMARK --set-xmark "+tunFlowSet)
	idxOwnIngress := strings.Index(prematchRules, "-i tun0 -j RETURN")
	idxRestoreTCPReply := strings.Index(prematchRules, "-p tcp -m conntrack --ctdir REPLY -m connmark --mark "+tunFlowMatch+" -j MARK --set-xmark "+inputSet)
	idxGenericReply := strings.Index(prematchRules, "-m conntrack --ctdir REPLY -j RETURN")
	if idxLo < 0 || idxMarkOrig < 0 || idxOwnIngress < 0 || idxRestoreTCPReply < 0 || idxGenericReply < 0 ||
		!(idxLo < idxMarkOrig && idxMarkOrig < idxOwnIngress && idxOwnIngress < idxRestoreTCPReply && idxRestoreTCPReply < idxGenericReply) {
		t.Fatalf("unexpected %s prerouting-prematch rule order (%s):\n%s", tool, scenario, prematchRules)
	}

	if isIPv6 {
		outputTProxyRules := run(toolPath, "-t", "mangle", "-S", redirect.tableName+"-output-tproxy")
		idxReply := strings.Index(outputTProxyRules, "--ctdir REPLY -j RETURN")
		idxReset := strings.Index(outputTProxyRules, "--mark "+formatSavedMark(resetMark, redirect.packetMarkMask(resetMark))+" -j RETURN")
		idxRestore := strings.Index(outputTProxyRules, "--mark "+formatSavedMark(redirect.tproxyMark, redirect.ctMarkMask)+" -m conntrack --ctdir ORIGINAL -j MARK --set-xmark "+iptablesMark(redirect.tproxyMark, redirect.packetMarkMask(redirect.tproxyMark)))
		idxTProxyReturn := strings.Index(outputTProxyRules, "--mark "+formatSavedMark(redirect.tproxyMark, redirect.packetMarkMask(redirect.tproxyMark))+" -j RETURN")
		if idxReply < 0 || idxReset < 0 || idxRestore < 0 || idxTProxyReturn < 0 ||
			!(idxReply < idxReset && idxReset < idxRestore && idxRestore < idxTProxyReturn) {
			t.Fatalf("unexpected output-tproxy rule order (%s):\n%s", scenario, outputTProxyRules)
		}
		if vpnService {
			idxGate := strings.Index(outputTProxyRules, "! -o tun0 -j RETURN")
			if idxGate < 0 || !(idxTProxyReturn < idxGate) {
				t.Fatalf("expected output-tproxy TPROXY restore before VpnService gate (%s):\n%s", scenario, outputTProxyRules)
			}
		}
	}
}

func testIPTablesForwardedTCPReplyDataPath(t *testing.T, run func(...string) string, inputMark, outputMark, resetMark uint32) {
	t.Helper()
	iptablesPath, err := exec.LookPath("iptables")
	if err != nil {
		t.Fatalf("lookup iptables: %v", err)
	}
	clientNS := "sing-tun-fwd-client"
	serverNS := "sing-tun-fwd-server"
	run("ip", "netns", "add", clientNS)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "delete", clientNS).Run() })
	run("ip", "netns", "add", serverNS)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "delete", serverNS).Run() })

	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "tun0", "type", "veth", "peer", "name", "client0", "netns", clientNS)
	run("ip", "addr", "add", "10.200.1.1/30", "dev", "tun0")
	run("ip", "link", "set", "tun0", "up")
	run("ip", "-n", clientNS, "link", "set", "lo", "up")
	run("ip", "-n", clientNS, "addr", "add", "10.200.1.2/30", "dev", "client0")
	run("ip", "-n", clientNS, "link", "set", "client0", "up")
	run("ip", "-n", clientNS, "route", "add", "default", "via", "10.200.1.1")

	run("ip", "link", "add", "wan0", "type", "veth", "peer", "name", "server0", "netns", serverNS)
	run("ip", "addr", "add", "10.200.2.1/30", "dev", "wan0")
	run("ip", "link", "set", "wan0", "up")
	run("ip", "-n", serverNS, "link", "set", "lo", "up")
	run("ip", "-n", serverNS, "addr", "add", "10.200.2.2/30", "dev", "server0")
	run("ip", "-n", serverNS, "link", "set", "server0", "up")
	run("ip", "-n", serverNS, "route", "add", "default", "via", "10.200.2.1")

	if err = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		t.Fatalf("enable ip_forward: %v", err)
	}

	redirect := &autoRedirect{
		tunOptions: &Options{
			Name:                   "tun0",
			Inet4Address:           []netip.Prefix{netip.MustParsePrefix("10.200.1.1/30")},
			AutoRedirectInputMark:  inputMark,
			AutoRedirectOutputMark: outputMark,
			AutoRedirectResetMark:  resetMark,
			AutoRedirectNFQueue:    100,
		},
		logger:             logger.NOP(),
		enableIPv4:         true,
		tableName:          "fwd-dp",
		customRedirectPort: 12345,
		interfaceFinder:    control.NewDefaultInterfaceFinder(),
	}
	redirect.configureMarks(false)
	localAddresses, err := redirect.findLocalAddresses()
	if err != nil {
		t.Fatalf("findLocalAddresses: %v", err)
	}
	redirect.localAddresses = localAddresses
	if err = redirect.setupIPTablesForFamily(&iptablesFamily{path: iptablesPath}); err != nil {
		t.Fatalf("setupIPTablesForFamily: %v", err)
	}

	// Route replies back to tun0 ONLY when carrying inputMark (simulating policy
	// routing where main/default table would otherwise misroute replies away from tun0).
	run("ip", "route", "add", "10.200.1.0/30", "dev", "tun0", "table", "200")
	run("ip", "rule", "add", "fwmark", iptablesMark(inputMark, redirect.packetMarkMask(inputMark)), "lookup", "200", "pref", "100")
	run("ip", "route", "del", "10.200.1.0/30", "dev", "tun0")

	var serverListener net.Listener
	if err = runInNetworkNamespace(serverNS, func() (listenErr error) {
		serverListener, listenErr = net.Listen("tcp4", "10.200.2.2:43210")
		return
	}); err != nil {
		t.Fatalf("listen in server netns: %v", err)
	}
	defer serverListener.Close()
	go func() {
		for {
			conn, acceptErr := serverListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	dialEcho := func(timeout time.Duration) error {
		return runInNetworkNamespace(clientNS, func() error {
			dialer := net.Dialer{Timeout: timeout}
			conn, dialErr := dialer.DialContext(t.Context(), "tcp4", "10.200.2.2:43210")
			if dialErr != nil {
				return dialErr
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
				return err
			}
			payload := []byte("forwarded-tcp-reply")
			if _, err := conn.Write(payload); err != nil {
				return err
			}
			buf := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, buf); err != nil {
				return err
			}
			if !bytes.Equal(buf, payload) {
				return errors.New("echo payload mismatch")
			}
			return nil
		})
	}

	if err = dialEcho(3 * time.Second); err != nil {
		t.Fatalf("forwarded TCP echo failed: %v", err)
	}

	counters := run(iptablesPath, "-t", "mangle", "-L", redirect.tableName+"-prerouting-prematch", "-v", "-n", "-x")
	var restoreHits uint64
	var foundRestore bool
	for line := range strings.SplitSeq(counters, "\n") {
		if strings.Contains(line, "MARK") && strings.Contains(line, "ctdir REPLY") && strings.Contains(line, "connmark match") {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				restoreHits, err = strconv.ParseUint(fields[0], 10, 64)
				if err != nil {
					t.Fatalf("parse reply mark restore counter %q: %v", line, err)
				}
				foundRestore = true
				break
			}
		}
	}
	if !foundRestore || restoreHits == 0 {
		t.Fatalf("expected prerouting-prematch forwarded TCP REPLY mark restore rule to match packets (found=%v hits=%d):\n%s", foundRestore, restoreHits, counters)
	}

	// Control check: deleting the forwarded TCP REPLY input-mark restore rule must break new connections.
	tunFlowConnMark := iptablesMark(redirect.tunFlowMark, redirect.ctMarkMask)
	inputPacketMark := iptablesMark(inputMark, redirect.packetMarkMask(inputMark))
	run(iptablesPath, "-t", "mangle", "-D", redirect.tableName+"-prerouting-prematch",
		"-p", "tcp", "-m", "conntrack", "--ctdir", "REPLY",
		"-m", "connmark", "--mark", tunFlowConnMark,
		"-j", "MARK", "--set-xmark", inputPacketMark)
	if err = dialEcho(600 * time.Millisecond); err == nil {
		t.Fatal("forwarded TCP echo unexpectedly succeeded after removing PREROUTING TCP REPLY input-mark restore rule")
	}
}

// Run with SING_TUN_TEST_IPTABLES=1 and CAP_SYS_ADMIN/CAP_NET_ADMIN.
// Verifies nftables PREROUTING pre-match emits the forwarded TCP REPLY
// input-mark restore rule only in AutoRedirectMarkMode and in exact order.
func TestNFTablesForwardedTCPReplyInputMark(t *testing.T) {
	if os.Getenv("SING_TUN_TEST_IPTABLES") != "1" {
		t.Skip("requires nftables and network namespace privileges")
	}
	if scenario := os.Getenv("SING_TUN_TEST_FWD_NFT_CASE"); scenario != "" {
		testNFTablesForwardedTCPReplyInputMark(t, scenario == "mark-mode")
		return
	}
	for _, scenario := range []string{"mark-mode", "non-mark-mode"} {
		t.Run(scenario, func(t *testing.T) {
			command := exec.Command(os.Args[0], "-test.run=^TestNFTablesForwardedTCPReplyInputMark$", "-test.v")
			command.Env = append(os.Environ(), "SING_TUN_TEST_FWD_NFT_CASE="+scenario)
			command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("isolated forwarded TCP reply nftables test (%s): %v\n%s", scenario, err, output)
			}
			if bytes.Contains(output, []byte("--- SKIP:")) {
				t.Skip(string(output))
			}
		})
	}
}

func testNFTablesForwardedTCPReplyInputMark(t *testing.T, markMode bool) {
	t.Helper()
	nft, err := nftables.New()
	if err != nil {
		t.Fatalf("create nftables conn: %v", err)
	}
	defer nft.CloseLasting()

	inputMark := effectiveMark(0, DefaultAutoRedirectInputMark, DefaultAutoRedirectInputMarkAndroid)
	outputMark := effectiveMark(0, DefaultAutoRedirectOutputMark, DefaultAutoRedirectOutputMarkAndroid)
	resetMark := effectiveMark(0, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid)
	redirect := &autoRedirect{
		tunOptions: &Options{
			Name:                   "tun0",
			Inet4Address:           []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
			BridgeInterface:        []string{"br0"},
			AutoRedirectInputMark:  inputMark,
			AutoRedirectOutputMark: outputMark,
			AutoRedirectResetMark:  resetMark,
			AutoRedirectMarkMode:   markMode,
			AutoRedirectNFQueue:    100,
		},
		logger:          logger.NOP(),
		enableIPv4:      true,
		tableName:       "fwd_nft_test",
		interfaceFinder: control.NewDefaultInterfaceFinder(),
	}
	redirect.configureMarks(false)

	table := nft.AddTable(&nftables.Table{
		Name:   redirect.tableName,
		Family: nftables.TableFamilyINet,
	})
	if err = redirect.nftablesCreateAddressSets(nft, table, routeAddresses{}, false); err != nil {
		t.Fatalf("nftablesCreateAddressSets: %v", err)
	}
	if err = redirect.nftablesCreateLocalAddressSets(nft, table, nil, nil); err != nil {
		t.Fatalf("nftablesCreateLocalAddressSets: %v", err)
	}
	chain := nft.AddChain(&nftables.Chain{
		Name:     "prerouting_prematch",
		Table:    table,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityMangle + 1),
		Type:     nftables.ChainTypeFilter,
	})
	if err = redirect.nftablesAddPreMatchRules(nft, table, chain, true); err != nil {
		t.Fatalf("nftablesAddPreMatchRules: %v", err)
	}
	if err = nft.Flush(); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("nftables unsupported by kernel: %v", err)
		}
		t.Fatalf("nftables flush: %v", err)
	}

	rules, err := nft.GetRules(table, chain)
	if err != nil {
		t.Fatalf("nftables GetRules: %v", err)
	}

	isIfnameReturn := func(rule *nftables.Rule, ifname string) bool {
		if len(rule.Exprs) != 3 {
			return false
		}
		m, ok1 := rule.Exprs[0].(*expr.Meta)
		c, ok2 := rule.Exprs[1].(*expr.Cmp)
		v, ok3 := rule.Exprs[2].(*expr.Verdict)
		return ok1 && ok2 && ok3 &&
			m.Key == expr.MetaKeyIIFNAME &&
			c.Op == expr.CmpOpEq && bytes.Equal(c.Data, nftablesIfname(ifname)) &&
			v.Kind == expr.VerdictReturn
	}
	isGenericReplyReturn := func(rule *nftables.Rule) bool {
		if len(rule.Exprs) != 3 {
			return false
		}
		ct, ok1 := rule.Exprs[0].(*expr.Ct)
		c, ok2 := rule.Exprs[1].(*expr.Cmp)
		v, ok3 := rule.Exprs[2].(*expr.Verdict)
		return ok1 && ok2 && ok3 &&
			ct.Key == expr.CtKeyDIRECTION &&
			c.Op == expr.CmpOpEq && bytes.Equal(c.Data, []byte{1}) &&
			v.Kind == expr.VerdictReturn
	}
	isTunOriginalMark := func(rule *nftables.Rule) bool {
		var sawIif, sawOrig, sawStoreCtMark bool
		wantMark := binaryutil.NativeEndian.PutUint32(redirect.tunFlowMark)
		for i, e := range rule.Exprs {
			switch ex := e.(type) {
			case *expr.Meta:
				if ex.Key == expr.MetaKeyIIFNAME && i+1 < len(rule.Exprs) {
					if c, ok := rule.Exprs[i+1].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && bytes.Equal(c.Data, nftablesIfname("tun0")) {
						sawIif = true
					}
				}
			case *expr.Ct:
				if ex.Key == expr.CtKeyDIRECTION && i+1 < len(rule.Exprs) {
					if c, ok := rule.Exprs[i+1].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && bytes.Equal(c.Data, []byte{0}) {
						sawOrig = true
					}
				}
				// sagernet/nftables expr.Ct.unmarshal only decodes NFTA_CT_DREG,
				// so a CT mark store (NFTA_CT_SREG) decodes with Register == 0.
				if ex.Key == expr.CtKeyMARK && (ex.SourceRegister || ex.Register == 0) {
					sawStoreCtMark = true
				}
			}
		}
		return sawIif && sawOrig && sawStoreCtMark && slices.ContainsFunc(rule.Exprs, func(e expr.Any) bool {
			bw, ok := e.(*expr.Bitwise)
			return ok && bytes.Equal(bw.Xor, wantMark)
		})
	}
	isTCPReplyRestoreInputMark := func(rule *nftables.Rule) bool {
		wantTunFlow := binaryutil.NativeEndian.PutUint32(redirect.tunFlowMark)
		wantInputMark := binaryutil.NativeEndian.PutUint32(inputMark)
		var sawTCP, sawReply, sawMatchTunFlow, sawSetInputMark bool
		for i, e := range rule.Exprs {
			switch ex := e.(type) {
			case *expr.Meta:
				if ex.Key == expr.MetaKeyL4PROTO && i+1 < len(rule.Exprs) {
					if c, ok := rule.Exprs[i+1].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && bytes.Equal(c.Data, []byte{unix.IPPROTO_TCP}) {
						sawTCP = true
					}
				}
				if ex.Key == expr.MetaKeyMARK && ex.SourceRegister {
					sawSetInputMark = true
				}
			case *expr.Ct:
				if ex.Key == expr.CtKeyDIRECTION && i+1 < len(rule.Exprs) {
					if c, ok := rule.Exprs[i+1].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && bytes.Equal(c.Data, []byte{1}) {
						sawReply = true
					}
				}
				if ex.Key == expr.CtKeyMARK && !ex.SourceRegister {
					for j := i + 1; j < len(rule.Exprs) && j <= i+2; j++ {
						if c, ok := rule.Exprs[j].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && bytes.Equal(c.Data, wantTunFlow) {
							sawMatchTunFlow = true
						}
					}
				}
			}
		}
		hasInputXor := slices.ContainsFunc(rule.Exprs, func(e expr.Any) bool {
			bw, ok := e.(*expr.Bitwise)
			return ok && bytes.Equal(bw.Xor, wantInputMark)
		})
		return sawTCP && sawReply && sawMatchTunFlow && sawSetInputMark && hasInputXor
	}

	idxOrig := slices.IndexFunc(rules, isTunOriginalMark)
	idxTunRet := slices.IndexFunc(rules, func(r *nftables.Rule) bool { return isIfnameReturn(r, "tun0") })
	idxBridgeRet := slices.IndexFunc(rules, func(r *nftables.Rule) bool { return isIfnameReturn(r, "br0") })
	idxRestore := slices.IndexFunc(rules, isTCPReplyRestoreInputMark)
	idxReplyRet := slices.IndexFunc(rules, isGenericReplyReturn)

	if markMode {
		if idxOrig < 0 || idxTunRet < 0 || idxBridgeRet < 0 || idxRestore < 0 || idxReplyRet < 0 ||
			!(idxOrig < idxTunRet && idxTunRet < idxBridgeRet && idxBridgeRet < idxRestore && idxRestore < idxReplyRet) {
			t.Fatalf("unexpected nftables mark-mode rule positions: orig=%d tunRet=%d bridgeRet=%d restore=%d replyRet=%d (total=%d)",
				idxOrig, idxTunRet, idxBridgeRet, idxRestore, idxReplyRet, len(rules))
		}
	} else {
		if idxOrig != -1 || idxRestore != -1 {
			t.Fatalf("unexpected mark-mode rules emitted in non-mark-mode: orig=%d restore=%d", idxOrig, idxRestore)
		}
		if idxTunRet < 0 || idxBridgeRet < 0 || idxReplyRet < 0 || !(idxTunRet < idxBridgeRet && idxBridgeRet < idxReplyRet) {
			t.Fatalf("unexpected nftables non-mark-mode rule positions: tunRet=%d bridgeRet=%d replyRet=%d (total=%d)",
				idxTunRet, idxBridgeRet, idxReplyRet, len(rules))
		}
	}
}
