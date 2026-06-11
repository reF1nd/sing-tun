//go:build with_gvisor

package tun

import (
	"net/netip"
	"slices"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

var _ stack.LinkEndpoint = (*LinkEndpointFilter)(nil)

type LinkEndpointFilter struct {
	stack.LinkEndpoint
	BroadcastAddress     netip.Addr
	Writer               GVisorTun
	Dispatcher           *ForwardDispatcher
	Inet4Address         netip.Addr
	Inet6Address         netip.Addr
	Inet4LocalAddresses  []netip.Addr
	Inet6LocalAddresses  []netip.Addr
	Inet4LoopbackAddress []netip.Addr
	Inet6LoopbackAddress []netip.Addr
}

func (w *LinkEndpointFilter) GSOMaxSize() uint32 {
	if gso, ok := w.LinkEndpoint.(stack.GSOEndpoint); ok {
		return gso.GSOMaxSize()
	}
	return 0
}

func (w *LinkEndpointFilter) SupportedGSO() stack.SupportedGSO {
	if gso, ok := w.LinkEndpoint.(stack.GSOEndpoint); ok {
		return gso.SupportedGSO()
	}
	return stack.GSONotSupported
}

func (w *LinkEndpointFilter) Attach(dispatcher stack.NetworkDispatcher) {
	if dispatcher == nil {
		w.LinkEndpoint.Attach(nil)
		return
	}
	w.LinkEndpoint.Attach(&networkDispatcherFilter{
		NetworkDispatcher:    dispatcher,
		broadcastAddress:     w.BroadcastAddress,
		writer:               w.Writer,
		dispatcher:           w.Dispatcher,
		inet4Address:         w.Inet4Address,
		inet6Address:         w.Inet6Address,
		inet4LocalAddresses:  w.Inet4LocalAddresses,
		inet6LocalAddresses:  w.Inet6LocalAddresses,
		inet4LoopbackAddress: w.Inet4LoopbackAddress,
		inet6LoopbackAddress: w.Inet6LoopbackAddress,
	})
}

var _ stack.NetworkDispatcher = (*networkDispatcherFilter)(nil)

type networkDispatcherFilter struct {
	stack.NetworkDispatcher
	broadcastAddress     netip.Addr
	writer               GVisorTun
	dispatcher           *ForwardDispatcher
	inet4Address         netip.Addr
	inet6Address         netip.Addr
	inet4LocalAddresses  []netip.Addr
	inet6LocalAddresses  []netip.Addr
	inet4LoopbackAddress []netip.Addr
	inet6LoopbackAddress []netip.Addr
}

func (w *networkDispatcherFilter) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	var network header.Network
	if protocol == header.IPv4ProtocolNumber {
		if headerPackets, loaded := pkt.Data().PullUp(header.IPv4MinimumSize); loaded {
			network = header.IPv4(headerPackets)
		}
	} else {
		if headerPackets, loaded := pkt.Data().PullUp(header.IPv6MinimumSize); loaded {
			network = header.IPv6(headerPackets)
		}
	}
	if network == nil {
		w.NetworkDispatcher.DeliverNetworkPacket(protocol, pkt)
		return
	}
	destination := AddrFromAddress(network.DestinationAddress())
	if destination == w.broadcastAddress || !destination.IsGlobalUnicast() {
		w.writer.WritePacket(pkt)
		return
	}
	if w.dispatcher != nil && pkt.GSOOptions.Type == stack.GSONone && !pkt.GSOOptions.NeedsCsum {
		if view, loaded := pkt.Data().PullUp(pkt.Data().Size()); loaded {
			consumed := w.dispatch(protocol, destination, view)
			w.dispatcher.Flush()
			if consumed {
				return
			}
		}
	}
	w.NetworkDispatcher.DeliverNetworkPacket(protocol, pkt)
}

func (w *networkDispatcherFilter) dispatch(protocol tcpip.NetworkProtocolNumber, destination netip.Addr, view []byte) bool {
	if protocol == header.IPv4ProtocolNumber {
		switch header.IPv4(view).TransportProtocol() {
		case header.TCPProtocolNumber:
			for _, inet4LoopbackAddress := range w.inet4LoopbackAddress {
				if destination == inet4LoopbackAddress {
					return false
				}
			}
		case header.ICMPv4ProtocolNumber:
			if destination == w.inet4Address || slices.Contains(w.inet4LocalAddresses, destination) {
				return false
			}
		}
	} else {
		ipHdr := header.IPv6(view)
		switch ipHdr.TransportProtocol() {
		case header.TCPProtocolNumber:
			for _, inet6LoopbackAddress := range w.inet6LoopbackAddress {
				if destination == inet6LoopbackAddress {
					return false
				}
			}
		case header.ICMPv6ProtocolNumber:
			if destination == w.inet6Address || slices.Contains(w.inet6LocalAddresses, destination) {
				return false
			}
		default:
			if ipHdr.IsValid(len(view)) {
				transportProto, _, fragment, transportPresent := skipIPv6ExtensionHeaders(uint8(ipHdr.TransportProtocol()), ipHdr.Payload())
				if !fragment && transportPresent && transportProto == uint8(header.ICMPv6ProtocolNumber) {
					if destination == w.inet6Address || slices.Contains(w.inet6LocalAddresses, destination) {
						return false
					}
				}
			}
		}
	}
	return w.dispatcher.Dispatch(view)
}
