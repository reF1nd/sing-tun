//go:build linux

package tun

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"

	"golang.org/x/sys/unix"
)

const (
	fwmarkTCPFlagFIN = 0x01
	fwmarkTCPFlagRST = 0x04
	fwmarkTCPFlagACK = 0x10
)

type fwmarkReflectHandler struct {
	AutoRedirectHandler
	rejectPort uint16
	acceptHits atomic.Int32
	rejectHits atomic.Int32
}

func (h *fwmarkReflectHandler) JudgeFlow(protocol uint8, _ netip.AddrPort, destination netip.AddrPort, _ []byte) FlowVerdict {
	if protocol == uint8(unix.IPPROTO_TCP) && destination.Port() == h.rejectPort {
		h.rejectHits.Add(1)
		return FlowVerdict{Action: ActionReject}
	}
	h.acceptHits.Add(1)
	return FlowVerdict{Action: ActionAccept}
}

type capturedTCPv6Packet struct {
	srcIP   netip.Addr
	dstIP   netip.Addr
	srcPort uint16
	dstPort uint16
	seq     uint32
	ack     uint32
	flags   uint8
}

type ipv6PacketSniffer struct {
	fd       int
	iface    string
	stop     atomic.Bool
	mu       sync.Mutex
	packets  []capturedTCPv6Packet
	doneChan chan struct{}
}

func startIPv6TCPPacketSniffer(t *testing.T, ifaceName string) *ipv6PacketSniffer {
	t.Helper()
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		t.Fatalf("lookup interface %s: %v", ifaceName, err)
	}
	// ETH_P_ALL must be passed in network byte order to AF_PACKET.
	protoNBO := int(htons(unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, protoNBO)
	if err != nil {
		t.Fatalf("open AF_PACKET on %s: %v", ifaceName, err)
	}
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: uint16(protoNBO),
		Ifindex:  iface.Index,
	}); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("bind AF_PACKET on %s: %v", ifaceName, err)
	}
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 50000}); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("set AF_PACKET rcvtimeo on %s: %v", ifaceName, err)
	}
	sniffer := &ipv6PacketSniffer{
		fd:       fd,
		iface:    ifaceName,
		doneChan: make(chan struct{}),
	}
	go sniffer.loop()
	t.Cleanup(sniffer.Close)
	return sniffer
}

func htons(value uint16) uint16 {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], value)
	return binary.NativeEndian.Uint16(buf[:])
}

func (s *ipv6PacketSniffer) loop() {
	defer close(s.doneChan)
	buf := make([]byte, 2048)
	for !s.stop.Load() {
		n, sa, err := unix.Recvfrom(s.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				continue
			}
			return
		}
		if ll, ok := sa.(*unix.SockaddrLinklayer); ok && ll.Pkttype != unix.PACKET_OUTGOING {
			continue
		}
		// IPv6 header (40 bytes) + TCP header (>= 20 bytes), NextHeader == IPPROTO_TCP.
		if n < 60 || buf[0]>>4 != 6 || buf[6] != unix.IPPROTO_TCP {
			continue
		}
		var srcBytes, dstBytes [16]byte
		copy(srcBytes[:], buf[8:24])
		copy(dstBytes[:], buf[24:40])
		pkt := capturedTCPv6Packet{
			srcIP:   netip.AddrFrom16(srcBytes),
			dstIP:   netip.AddrFrom16(dstBytes),
			srcPort: binary.BigEndian.Uint16(buf[40:42]),
			dstPort: binary.BigEndian.Uint16(buf[42:44]),
			seq:     binary.BigEndian.Uint32(buf[44:48]),
			ack:     binary.BigEndian.Uint32(buf[48:52]),
			flags:   buf[53],
		}
		s.mu.Lock()
		s.packets = append(s.packets, pkt)
		s.mu.Unlock()
	}
}

func (s *ipv6PacketSniffer) Close() {
	if s.stop.Swap(true) {
		return
	}
	<-s.doneChan
	_ = unix.Close(s.fd)
}

func (s *ipv6PacketSniffer) matching(pred func(capturedTCPv6Packet) bool) []capturedTCPv6Packet {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result []capturedTCPv6Packet
	for _, pkt := range s.packets {
		if pred(pkt) {
			result = append(result, pkt)
		}
	}
	return result
}

func resolveIP6TablesPath(t *testing.T) string {
	t.Helper()
	if path, err := exec.LookPath("ip6tables"); err == nil {
		return path
	}
	for _, candidate := range []string{"/usr/sbin/ip6tables", "/sbin/ip6tables", "/system/bin/ip6tables"} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	t.Fatal("ip6tables binary not found")
	return ""
}

// Run with SING_TUN_TEST_IPTABLES=1 and CAP_SYS_ADMIN/CAP_NET_ADMIN (works with
// both native GOOS=linux and cross-compiled GOOS=android binaries inside a
// privileged Linux container).
//
// Verifies that under Android VpnService IPv6 TPROXY with net.ipv6.fwmark_reflect=1:
//   - early-close (SYN_SENT closed before SYN-ACK): kernel-generated RST reflects
//     the listener's protected mark (outputMark|0x20000), yet is restored to
//     tproxyPacketMark in sing-box-output-tproxy, routed back to lo, clears the
//     TPROXY SYN-RECV socket, and never leaks onto wlan0 (tested with both a
//     global IPv6 destination and a FakeIP fc00::/18 destination).
//   - time-wait (client active close -> orphaned FIN_WAIT_2 timewait_sock ->
//     server FIN): kernel-generated final ACK reflects the protected mark, yet is
//     restored to tproxyPacketMark, routed back to lo, clears the TPROXY LAST-ACK
//     socket, and never leaks onto wlan0.
//   - protected-bypass & reject: protected outbound flows without tproxyConnMark
//     still exit wlan0, and NFQUEUE ActionReject flows still reset cleanly.
func TestIPTablesTProxyFWMarkReflect(t *testing.T) {
	if os.Getenv("SING_TUN_TEST_IPTABLES") != "1" {
		t.Skip("requires ip6tables, iproute2 and network namespace privileges")
	}
	if scenario := os.Getenv("SING_TUN_TEST_IPTABLES_CASE"); scenario != "" {
		testIPTablesTProxyFWMarkReflect(t, os.Getenv("SING_TUN_TEST_IPTABLES_LAYOUT"), scenario)
		return
	}
	layouts := []string{"default", "explicit-reset"}
	scenarios := []string{"early-close", "early-close-fakeip", "time-wait", "protected-bypass", "reject"}
	for _, layout := range layouts {
		for _, scenario := range scenarios {
			t.Run(layout+"/"+scenario, func(t *testing.T) {
				command := exec.Command(os.Args[0], "-test.run=^TestIPTablesTProxyFWMarkReflect$", "-test.v")
				command.Env = append(os.Environ(),
					"SING_TUN_TEST_IPTABLES_LAYOUT="+layout,
					"SING_TUN_TEST_IPTABLES_CASE="+scenario,
				)
				command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
				if output, err := command.CombinedOutput(); err != nil {
					t.Fatalf("isolated TPROXY fwmark_reflect test (%s/%s): %v\n%s", layout, scenario, err, output)
				}
			})
		}
	}
}

func testIPTablesTProxyFWMarkReflect(t *testing.T, layout string, scenario string) {
	t.Helper()
	ip6tablesPath := resolveIP6TablesPath(t)
	run := func(args ...string) string {
		t.Helper()
		output, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, output)
		}
		return string(output)
	}
	writeSysctl := func(path string, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
			t.Fatalf("write %s=%s: %v", path, value, err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if strings.TrimSpace(string(got)) != value {
			t.Fatalf("sysctl %s = %q, want %q", path, strings.TrimSpace(string(got)), value)
		}
	}

	peer := "sing-tun-fwr-" + strconv.Itoa(os.Getpid())
	run("ip", "netns", "add", peer)
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "delete", peer).Run()
	})

	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "tun0", "type", "dummy")
	run("ip", "addr", "add", "fdfe:dcba:9876::1/126", "dev", "tun0", "nodad")
	run("ip", "link", "set", "tun0", "up")

	run("ip", "link", "add", "wlan0", "type", "veth", "peer", "name", "peer0", "netns", peer)
	run("ip", "addr", "add", "2001:db8:cafe::1/64", "dev", "wlan0", "nodad")
	run("ip", "link", "set", "wlan0", "up")
	run("ip", "-n", peer, "link", "set", "lo", "up")
	run("ip", "-n", peer, "addr", "add", "2001:db8:cafe::2/64", "dev", "peer0", "nodad")
	run("ip", "-n", peer, "addr", "add", "2001:db8:dead::2/128", "dev", "lo", "nodad")
	run("ip", "-n", peer, "link", "set", "peer0", "up")
	run("ip", "-n", peer, "route", "add", "default", "via", "2001:db8:cafe::1", "dev", "peer0")

	// Seed static neighbor so leaked packets on wlan0 are transmitted immediately
	// without waiting for NDP resolution.
	peerMAC := strings.TrimSpace(run("ip", "-n", peer, "-o", "link", "show", "dev", "peer0"))
	var peerLLAddr string
	fields := strings.Fields(peerMAC)
	for i := range len(fields) - 1 {
		if fields[i] == "link/ether" {
			peerLLAddr = fields[i+1]
			break
		}
	}
	if peerLLAddr == "" {
		t.Fatalf("failed to parse peer0 MAC from %q", peerMAC)
	}
	run("ip", "-6", "neigh", "replace", "2001:db8:cafe::2", "lladdr", peerLLAddr, "dev", "wlan0", "nud", "permanent")

	writeSysctl("/proc/sys/net/ipv6/fwmark_reflect", "1")
	writeSysctl("/proc/sys/net/ipv4/tcp_fwmark_accept", "1")
	writeSysctl("/proc/sys/net/ipv4/tcp_synack_retries", "5")

	tunIface, err := net.InterfaceByName("tun0")
	if err != nil {
		t.Fatalf("lookup tun0: %v", err)
	}
	vpnTable := strconv.Itoa(tunIface.Index + androidRouteTableOffsetFromIndex)
	const physicalTable = "1030"
	run("ip", "-6", "route", "add", "default", "dev", "tun0", "src", "fdfe:dcba:9876::1", "table", vpnTable)
	run("ip", "-6", "route", "add", "default", "via", "2001:db8:cafe::2", "dev", "wlan0", "table", physicalTable)
	run("ip", "-6", "rule", "add", "pref", "13000", "fwmark", "0x0/0x20000", "iif", "lo", "uidrange", "0-99999", "lookup", vpnTable)
	run("ip", "-6", "rule", "add", "pref", "31000", "fwmark", "0x0/0xffff", "iif", "lo", "lookup", physicalTable)

	listener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6unspecified, Port: 0})
	if err != nil {
		t.Fatalf("listen tcp6: %v", err)
	}
	defer listener.Close()
	listenPort := listener.Addr().(*net.TCPAddr).Port

	resetMark := uint32(DefaultAutoRedirectResetMarkAndroid)
	if layout == "explicit-reset" {
		resetMark = 0x800000
	}
	handler := &fwmarkReflectHandler{rejectPort: 444}
	redirect := &autoRedirect{
		tunOptions: &Options{
			Name:                   "tun0",
			Inet6Address:           []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
			AutoRedirectInputMark:  DefaultAutoRedirectInputMarkAndroid,
			AutoRedirectOutputMark: DefaultAutoRedirectOutputMarkAndroid,
			AutoRedirectResetMark:  resetMark,
			AutoRedirectNFQueue:    100,
		},
		handler:           handler,
		logger:            logger.NOP(),
		enableIPv6:        true,
		androidVPNService: true,
		tableName:         "fwr-test",
		interfaceFinder:   control.NewDefaultInterfaceFinder(),
		customRedirectPortFunc: func() int {
			return listenPort
		},
		customRedirectListenerFD: func() (int, error) {
			return control.Conn0(listener, func(fd uintptr) (int, error) {
				return unix.Dup(int(fd))
			})
		},
	}
	if err = redirect.startRedirectServer(); err != nil {
		t.Fatalf("startRedirectServer: %v", err)
	}
	if !redirect.tproxyEnabled() {
		t.Fatal("expected tproxyEnabled() == true after startRedirectServer")
	}
	redirect.configureMarks(redirect.tproxyEnabled())

	// Verify production prepareCustomTransparentListener configured the listener FD.
	var gotTransparent, gotMark int
	err = control.Conn(listener, func(fd uintptr) error {
		var sockErr error
		gotTransparent, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT)
		if sockErr != nil {
			return sockErr
		}
		gotMark, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		return sockErr
	})
	if err != nil {
		t.Fatalf("inspect listener socket options: %v", err)
	}
	wantListenerMark := int(DefaultAutoRedirectOutputMarkAndroid | androidSecureVPNMask)
	if gotTransparent != 1 || gotMark != wantListenerMark {
		t.Fatalf("listener opts: IPV6_TRANSPARENT=%d SO_MARK=0x%x, want 1 and 0x%x", gotTransparent, gotMark, wantListenerMark)
	}

	if runtime.GOOS == "android" {
		wantTProxy := uint32(0x800000)
		wantMask := uint32(0xe00000)
		if layout == "explicit-reset" {
			wantTProxy = 0x4000000
			wantMask = 0x4e00000
		}
		if redirect.tproxyMark != wantTProxy || redirect.androidMarkMask != wantMask {
			t.Fatalf("android marks (%s): tproxy=0x%x mask=0x%x, want 0x%x and 0x%x",
				layout, redirect.tproxyMark, redirect.androidMarkMask, wantTProxy, wantMask)
		}
	}

	if err = redirect.startNFQueue(routeAddresses{}); err != nil {
		t.Fatalf("startNFQueue: %v", err)
	}
	t.Cleanup(func() {
		_ = redirect.nfqueueHandler.Close()
	})
	if err = redirect.setupRedirectRoutes(routeAddresses{}); err != nil {
		t.Fatalf("setupRedirectRoutes: %v", err)
	}
	t.Cleanup(redirect.cleanupRedirectRoutes)
	localAddresses, err := redirect.findLocalAddresses()
	if err != nil {
		t.Fatalf("findLocalAddresses: %v", err)
	}
	redirect.localAddresses = localAddresses
	if err = redirect.setupIPTablesForFamily(&iptablesFamily{path: ip6tablesPath, isIPv6: true, tproxy: true}); err != nil {
		t.Fatalf("setupIPTablesForFamily: %v", err)
	}

	// Verify route prerequisites matching Android VpnService behavior.
	targetIP := netip.MustParseAddr("2001:db8:beef::1")
	if scenario == "early-close-fakeip" {
		targetIP = netip.MustParseAddr("fc00::d1cd")
	}
	assertRoute := func(mark uint32, wantSubstr string) {
		t.Helper()
		out := run("ip", "-6", "route", "get", targetIP.String(), "from", "fdfe:dcba:9876::1", "mark", iptablesHex(mark))
		if !strings.Contains(out, wantSubstr) {
			t.Fatalf("route get dst=%s mark=0x%x = %q, want substring %q", targetIP, mark, strings.TrimSpace(out), wantSubstr)
		}
	}
	assertRoute(0, "dev tun0")
	assertRoute(androidSecureVPNMask, "dev wlan0")
	assertRoute(DefaultAutoRedirectOutputMarkAndroid|androidSecureVPNMask, "dev wlan0")
	assertRoute(redirect.tproxyMark, "dev lo")
	if runtime.GOOS == "android" {
		assertRoute(redirect.tproxyMark|androidSecureVPNMask, "dev lo")
	}

	// Verify output-tproxy rule order explicitly places connmark restore before ! -o tun0.
	formatSavedMark := func(value uint32, mask uint32) string {
		if mask == ^uint32(0) {
			return iptablesHex(value)
		}
		return iptablesMark(value, mask)
	}
	chainRules := run(ip6tablesPath, "-t", "mangle", "-S", redirect.tableName+"-output-tproxy")
	idxReply := strings.Index(chainRules, "--ctdir REPLY -j RETURN")
	idxReset := strings.Index(chainRules, "--mark "+formatSavedMark(resetMark, redirect.packetMarkMask(resetMark))+" -j RETURN")
	idxRestore := strings.Index(chainRules, "--mark "+formatSavedMark(redirect.tproxyMark, redirect.ctMarkMask)+" -m conntrack --ctdir ORIGINAL -j MARK --set-xmark "+iptablesMark(redirect.tproxyMark, redirect.packetMarkMask(redirect.tproxyMark)))
	idxTProxyReturn := strings.Index(chainRules, "--mark "+formatSavedMark(redirect.tproxyMark, redirect.packetMarkMask(redirect.tproxyMark))+" -j RETURN")
	idxGate := strings.Index(chainRules, "! -o tun0 -j RETURN")
	if idxReply < 0 || idxReset < 0 || idxRestore < 0 || idxTProxyReturn < 0 || idxGate < 0 ||
		!(idxReply < idxReset && idxReset < idxRestore && idxRestore < idxTProxyReturn && idxTProxyReturn < idxGate) {
		t.Fatalf("unexpected output-tproxy rule order:\n%s", chainRules)
	}

	switch scenario {
	case "early-close", "early-close-fakeip":
		runEarlyCloseReflectCase(t, ip6tablesPath, run, targetIP, 443)
	case "time-wait":
		runTimeWaitReflectCase(t, run, listener, targetIP, 443)
	case "protected-bypass":
		runProtectedBypassCase(t, peer, netip.MustParseAddr("2001:db8:dead::2"), 43210)
	case "reject":
		runRejectReflectCase(t, ip6tablesPath, run, redirect.tableName+"-reset", handler, targetIP, 444)
	default:
		t.Fatalf("unknown scenario %q", scenario)
	}
}

func runEarlyCloseReflectCase(t *testing.T, ip6tablesPath string, run func(...string) string, targetIP netip.Addr, targetPort uint16) {
	t.Helper()
	clientIP := netip.MustParseAddr("fdfe:dcba:9876::1")
	wlanSniffer := startIPv6TCPPacketSniffer(t, "wlan0")
	loSniffer := startIPv6TCPPacketSniffer(t, "lo")

	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = unix.Close(fd)
		}
	}()
	if err = unix.Bind(fd, &unix.SockaddrInet6{Addr: clientIP.As16()}); err != nil {
		t.Fatalf("bind client socket: %v", err)
	}
	localSA, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatalf("getsockname: %v", err)
	}
	clientPort := uint16(localSA.(*unix.SockaddrInet6).Port)

	dropRule := []string{
		"-i", "lo", "-p", "tcp",
		"-s", targetIP.String(), "--sport", strconv.Itoa(int(targetPort)),
		"-d", clientIP.String(), "--dport", strconv.Itoa(int(clientPort)),
		"--tcp-flags", "SYN,ACK", "SYN,ACK",
		"-j", "DROP",
	}
	run(append([]string{ip6tablesPath, "-t", "filter", "-I", "INPUT", "1"}, dropRule...)...)
	dropRemoved := false
	removeDrop := func() {
		if dropRemoved {
			return
		}
		dropRemoved = true
		_ = exec.Command(ip6tablesPath, append([]string{"-t", "filter", "-D", "INPUT"}, dropRule...)...).Run()
	}
	defer removeDrop()

	err = unix.Connect(fd, &unix.SockaddrInet6{Addr: targetIP.As16(), Port: int(targetPort)})
	if err != nil && !errors.Is(err, unix.EINPROGRESS) {
		t.Fatalf("non-blocking connect: %v", err)
	}

	// Wait until TPROXY listener creates SYN-RECV and its initial SYN-ACK hits the DROP rule.
	hasSynRecv := func() bool {
		out := run("ss", "-6Htan", "state", "syn-recv")
		wantPeer := "[" + clientIP.String() + "]:" + strconv.Itoa(int(clientPort))
		wantLocal := "[" + targetIP.String() + "]:" + strconv.Itoa(int(targetPort))
		for line := range strings.SplitSeq(out, "\n") {
			if strings.Contains(line, wantLocal) && strings.Contains(line, wantPeer) {
				return true
			}
		}
		return false
	}
	dropHit := func() bool {
		out := run(ip6tablesPath, "-t", "filter", "-L", "INPUT", "-v", "-n", "-x")
		for line := range strings.SplitSeq(out, "\n") {
			if strings.Contains(line, "spt:"+strconv.Itoa(int(targetPort))) &&
				strings.Contains(line, "dpt:"+strconv.Itoa(int(clientPort))) &&
				strings.Contains(line, "DROP") {
				fields := strings.Fields(line)
				if len(fields) > 0 && fields[0] != "0" {
					return true
				}
			}
		}
		return false
	}
	waitUntil(t, 3*time.Second, "SYN-RECV + dropped initial SYN-ACK", func() bool {
		return hasSynRecv() && dropHit()
	})

	// Close the client while in SYN_SENT, then allow the retransmitted SYN-ACK through.
	if err = unix.Close(fd); err != nil {
		t.Fatalf("close client socket: %v", err)
	}
	closed = true
	removeDrop()

	isClientRST := func(pkt capturedTCPv6Packet) bool {
		return pkt.srcIP == clientIP && pkt.dstIP == targetIP &&
			pkt.srcPort == clientPort && pkt.dstPort == targetPort &&
			pkt.flags&fwmarkTCPFlagRST != 0
	}

	// Wait for the retransmitted SYN-ACK (~1s) to trigger the kernel-generated RST and clear SYN-RECV.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if leaked := wlanSniffer.matching(isClientRST); len(leaked) > 0 {
			mangle := run(ip6tablesPath, "-t", "mangle", "-L", "-v", "-n")
			t.Fatalf("reflected IPv6 RST leaked onto wlan0 (%d pkts, first=%+v)\nmangle:\n%s", len(leaked), leaked[0], mangle)
		}
		if len(loSniffer.matching(isClientRST)) > 0 && !hasSynRecv() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if leaked := wlanSniffer.matching(isClientRST); len(leaked) > 0 {
		t.Fatalf("reflected IPv6 RST leaked onto wlan0 (%d pkts)", len(leaked))
	}
	if delivered := loSniffer.matching(isClientRST); len(delivered) == 0 {
		mangle := run(ip6tablesPath, "-t", "mangle", "-L", "-v", "-n")
		ssOut := run("ss", "-6Htano")
		t.Fatalf("expected reflected RST delivered via lo, got 0\nss:\n%s\nmangle:\n%s", ssOut, mangle)
	}
	if hasSynRecv() {
		ssOut := run("ss", "-6Htano")
		t.Fatalf("TPROXY SYN-RECV socket did not clear after reflected RST\nss:\n%s", ssOut)
	}
}

func runTimeWaitReflectCase(t *testing.T, run func(...string) string, listener *net.TCPListener, targetIP netip.Addr, targetPort uint16) {
	t.Helper()
	clientIP := netip.MustParseAddr("fdfe:dcba:9876::1")
	wlanSniffer := startIPv6TCPPacketSniffer(t, "wlan0")
	loSniffer := startIPv6TCPPacketSniffer(t, "lo")

	type acceptedConn struct {
		conn *net.TCPConn
		err  error
	}
	acceptCh := make(chan acceptedConn, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		acceptCh <- acceptedConn{conn: conn, err: err}
	}()

	dialer := net.Dialer{Timeout: 3 * time.Second}
	clientConn, err := dialer.DialContext(t.Context(), "tcp6", net.JoinHostPort(targetIP.String(), strconv.Itoa(int(targetPort))))
	if err != nil {
		t.Fatalf("dial through TPROXY: %v", err)
	}
	clientPort := uint16(clientConn.LocalAddr().(*net.TCPAddr).Port)

	var serverConn *net.TCPConn
	select {
	case res := <-acceptCh:
		if res.err != nil {
			_ = clientConn.Close()
			t.Fatalf("accept TPROXY conn: %v", res.err)
		}
		serverConn = res.conn
	case <-time.After(3 * time.Second):
		_ = clientConn.Close()
		t.Fatal("timed out waiting for TPROXY Accept")
	}
	defer func() {
		if serverConn != nil {
			_ = serverConn.Close()
		}
	}()

	if localAddr := serverConn.LocalAddr().(*net.TCPAddr); !localAddr.IP.Equal(targetIP.AsSlice()) || localAddr.Port != int(targetPort) {
		t.Fatalf("unexpected TPROXY server local addr %v, want [%s]:%d", localAddr, targetIP, targetPort)
	}

	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
	var wg sync.WaitGroup
	var serverReadErr error
	wg.Go(func() {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(serverConn, buf); err != nil {
			serverReadErr = err
			return
		}
		if string(buf) != "ping" {
			serverReadErr = errors.New("unexpected payload: " + string(buf))
			return
		}
		_, serverReadErr = serverConn.Write([]byte("pong"))
	})
	if _, err = clientConn.Write([]byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	reply := make([]byte, 4)
	if _, err = io.ReadFull(clientConn, reply); err != nil {
		t.Fatalf("client read: %v", err)
	}
	wg.Wait()
	if serverReadErr != nil {
		t.Fatalf("server exchange: %v", serverReadErr)
	}
	if string(reply) != "pong" {
		t.Fatalf("got reply %q, want pong", string(reply))
	}

	// Client initiates graceful active close while server keeps its end open.
	if err = clientConn.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}
	eofBuf := make([]byte, 1)
	if n, err := serverConn.Read(eofBuf); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected server EOF after client FIN, got n=%d err=%v", n, err)
	}

	// Wait until the orphaned client socket enters tcp_timewait_sock (FIN-WAIT-2 with timewait timer).
	wantClientLocal := "[" + clientIP.String() + "]:" + strconv.Itoa(int(clientPort))
	wantClientPeer := "[" + targetIP.String() + "]:" + strconv.Itoa(int(targetPort))
	waitUntil(t, 3*time.Second, "client orphaned FIN-WAIT-2 timewait_sock", func() bool {
		out := run("ss", "-6Htano", "state", "fin-wait-2")
		for line := range strings.SplitSeq(out, "\n") {
			if strings.Contains(line, wantClientLocal) && strings.Contains(line, wantClientPeer) && strings.Contains(line, "timewait") {
				return true
			}
		}
		return false
	})

	// Now server closes, sending FIN to the client's tcp_timewait_sock.
	if err = serverConn.Close(); err != nil {
		t.Fatalf("server close: %v", err)
	}
	serverConn = nil

	// Find the server FIN sequence number on lo so we assert on the exact final ACK (ack == finSeq+1).
	var finSeq uint32
	waitUntil(t, 2*time.Second, "server FIN on lo", func() bool {
		fins := loSniffer.matching(func(pkt capturedTCPv6Packet) bool {
			return pkt.srcIP == targetIP && pkt.dstIP == clientIP &&
				pkt.srcPort == targetPort && pkt.dstPort == clientPort &&
				pkt.flags&fwmarkTCPFlagFIN != 0
		})
		if len(fins) > 0 {
			finSeq = fins[0].seq
			return true
		}
		return false
	})

	isFinalACK := func(pkt capturedTCPv6Packet) bool {
		return pkt.srcIP == clientIP && pkt.dstIP == targetIP &&
			pkt.srcPort == clientPort && pkt.dstPort == targetPort &&
			pkt.flags&fwmarkTCPFlagACK != 0 && pkt.ack == finSeq+1
	}
	hasServerLastAck := func() bool {
		out := run("ss", "-6Htan", "state", "last-ack")
		for line := range strings.SplitSeq(out, "\n") {
			if strings.Contains(line, wantClientPeer) && strings.Contains(line, wantClientLocal) {
				return true
			}
		}
		return false
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if leaked := wlanSniffer.matching(isFinalACK); len(leaked) > 0 {
			t.Fatalf("reflected TIME_WAIT ACK leaked onto wlan0 (%d pkts, first=%+v)", len(leaked), leaked[0])
		}
		if len(loSniffer.matching(isFinalACK)) > 0 && !hasServerLastAck() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if leaked := wlanSniffer.matching(isFinalACK); len(leaked) > 0 {
		t.Fatalf("reflected TIME_WAIT ACK leaked onto wlan0 (%d pkts)", len(leaked))
	}
	if delivered := loSniffer.matching(isFinalACK); len(delivered) == 0 {
		ssOut := run("ss", "-6Htano")
		t.Fatalf("expected final TIME_WAIT ACK delivered via lo (want ack=%d), got 0\nss:\n%s", finSeq+1, ssOut)
	}
	if hasServerLastAck() {
		ssOut := run("ss", "-6Htano")
		t.Fatalf("TPROXY socket remained stuck in LAST-ACK after server FIN\nss:\n%s", ssOut)
	}
}

func runProtectedBypassCase(t *testing.T, peer string, peerAddr netip.Addr, peerPort uint16) {
	t.Helper()
	var peerListener net.Listener
	err := runInNetworkNamespace(peer, func() (listenErr error) {
		peerListener, listenErr = net.Listen("tcp6", net.JoinHostPort(peerAddr.String(), strconv.Itoa(int(peerPort))))
		return
	})
	if err != nil {
		t.Fatalf("listen in peer netns: %v", err)
	}
	defer peerListener.Close()
	go func() {
		conn, acceptErr := peerListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	dialer := net.Dialer{
		Timeout: 3 * time.Second,
		Control: control.RoutingMark(androidSecureVPNMask),
	}
	conn, err := dialer.DialContext(t.Context(), "tcp6", net.JoinHostPort(peerAddr.String(), strconv.Itoa(int(peerPort))))
	if err != nil {
		t.Fatalf("protected outbound dial failed: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	const msg = "protected-ok"
	if _, err = conn.Write([]byte(msg)); err != nil {
		t.Fatalf("protected outbound write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err = io.ReadFull(conn, buf); err != nil {
		t.Fatalf("protected outbound read: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("protected outbound reply = %q, want %q", string(buf), msg)
	}
}

func runRejectReflectCase(t *testing.T, ip6tablesPath string, run func(...string) string, resetChain string, handler *fwmarkReflectHandler, targetIP netip.Addr, rejectPort uint16) {
	t.Helper()
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(t.Context(), "tcp6", net.JoinHostPort(targetIP.String(), strconv.Itoa(int(rejectPort))))
	if err == nil {
		_ = conn.Close()
		t.Fatal("ActionReject connection unexpectedly succeeded")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		resetOut := run(ip6tablesPath, "-t", "filter", "-L", resetChain, "-v", "-n", "-x")
		t.Fatalf("ActionReject dial error = %v, want ECONNREFUSED\n%s", err, resetOut)
	}
	if handler.rejectHits.Load() == 0 {
		t.Fatal("expected NFQUEUE JudgeFlow to observe rejected flow")
	}
	resetOut := run(ip6tablesPath, "-t", "filter", "-L", resetChain, "-v", "-n", "-x")
	var resetHit bool
	for line := range strings.SplitSeq(resetOut, "\n") {
		if strings.Contains(line, "REJECT") && strings.Contains(line, "tcp-reset") {
			fields := strings.Fields(line)
			if len(fields) > 0 && fields[0] != "0" {
				resetHit = true
				break
			}
		}
	}
	if !resetHit {
		t.Fatalf("expected %s tcp-reset rule to match rejected SYN:\n%s", resetChain, resetOut)
	}
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}
