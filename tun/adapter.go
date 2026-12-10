// Package tun implements an Apache-2.0 gVisor netstack TUN-to-Engine adapter
// without opening any localhost SOCKS/HTTP listening sockets and without GPL dependencies.
package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const defaultNICID tcpip.NICID = 1

var (
	ErrInvalidOptions      = errors.New("invalid tun stack options")
	ErrUnsupportedPlatform = errors.New("fd-based TUN is unsupported on this OS")
)

// Options configures the userspace gVisor netstack attached to a TUN device.
type Options struct {
	MTU            uint32
	Inet4Address   string
	RejectIPv6     bool
	MaxInFlightTCP int
	UDPIdleTimeout time.Duration
}

// Handler receives accepted TCP streams, UDP associations, and optional DNS queries
// directly from the gVisor netstack without any localhost proxy socket.
type Handler interface {
	DialTCP(ctx context.Context, dstAddr string) (net.Conn, error)
	DialUDP(ctx context.Context, dstAddr string) (net.PacketConn, error)
	HandleDNS(ctx context.Context, query []byte) ([]byte, error)
}

// Stack wraps a gVisor netstack bound to a TUN link endpoint.
type Stack struct {
	netstack      *stack.Stack
	endpoint      stack.LinkEndpoint
	handler       Handler
	opts          Options
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	closeOnce     sync.Once
	uplinkBytes   atomic.Uint64
	downlinkBytes atomic.Uint64
}

// NewFromLinkEndpoint attaches a userspace gVisor TCP/IP stack to an arbitrary LinkEndpoint
// (fdbased on Android/Linux/Darwin or in-memory channel.Endpoint in tests).
func NewFromLinkEndpoint(ep stack.LinkEndpoint, opts Options, handler Handler) (*Stack, error) {
	if ep == nil || handler == nil {
		return nil, ErrInvalidOptions
	}
	if opts.MTU == 0 {
		opts.MTU = 1400
	}
	if opts.MaxInFlightTCP <= 0 {
		opts.MaxInFlightTCP = 512
	}
	if opts.UDPIdleTimeout <= 0 {
		opts.UDPIdleTimeout = 60 * time.Second
	}
	if opts.Inet4Address == "" {
		opts.Inet4Address = "100.65.1.1/30"
	}
	prefix, err := netip.ParsePrefix(opts.Inet4Address)
	if err != nil || !prefix.Addr().Is4() {
		return nil, fmt.Errorf("%w: invalid inet4_address %q", ErrInvalidOptions, opts.Inet4Address)
	}

	netProtos := []stack.NetworkProtocolFactory{ipv4.NewProtocol}
	if !opts.RejectIPv6 {
		netProtos = append(netProtos, ipv6.NewProtocol)
	}
	s := stack.New(stack.Options{
		NetworkProtocols: netProtos,
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
		},
	})

	if tcpipErr := s.CreateNIC(defaultNICID, ep); tcpipErr != nil {
		s.Destroy()
		return nil, fmt.Errorf("create gvisor NIC: %s", tcpipErr)
	}

	addr4 := prefix.Addr().As4()
	if tcpipErr := s.AddProtocolAddress(defaultNICID, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(addr4),
			PrefixLen: prefix.Bits(),
		},
	}, stack.AddressProperties{}); tcpipErr != nil {
		s.Destroy()
		return nil, fmt.Errorf("add ipv4 address: %s", tcpipErr)
	}

	// Accept packets destined for any remote IP routed into the TUN interface.
	if tcpipErr := s.SetPromiscuousMode(defaultNICID, true); tcpipErr != nil {
		s.Destroy()
		return nil, fmt.Errorf("set promiscuous mode: %s", tcpipErr)
	}
	if tcpipErr := s.SetSpoofing(defaultNICID, true); tcpipErr != nil {
		s.Destroy()
		return nil, fmt.Errorf("set spoofing: %s", tcpipErr)
	}

	routes := []tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: defaultNICID}}
	if !opts.RejectIPv6 {
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: defaultNICID})
	}
	s.SetRouteTable(routes)

	ctx, cancel := context.WithCancel(context.Background())
	ts := &Stack{
		netstack: s,
		endpoint: ep,
		handler:  handler,
		opts:     opts,
		ctx:      ctx,
		cancel:   cancel,
	}

	tcpFwd := tcp.NewForwarder(s, 0, opts.MaxInFlightTCP, ts.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, ts.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return ts, nil
}

func (s *Stack) handleTCP(req *tcp.ForwarderRequest) {
	if s.ctx.Err() != nil {
		req.Complete(true)
		return
	}
	id := req.ID()
	dstAddr := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))

	var wq waiter.Queue
	ep, tcpipErr := req.CreateEndpoint(&wq)
	if tcpipErr != nil {
		req.Complete(true)
		return
	}
	req.Complete(false)

	localConn := gonet.NewTCPConn(&wq, ep)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer localConn.Close()

		connCtx, cancelConn := context.WithCancel(s.ctx)
		defer cancelConn()
		remoteConn, err := s.handler.DialTCP(connCtx, dstAddr)
		if err != nil {
			return
		}
		defer remoteConn.Close()
		stopWatch := context.AfterFunc(connCtx, func() {
			_ = remoteConn.Close()
			_ = localConn.Close()
		})
		defer stopWatch()

		var copyWG sync.WaitGroup
		copyWG.Add(2)
		go func() {
			defer copyWG.Done()
			_, _ = io.Copy(&countingWriter{w: remoteConn, counter: &s.uplinkBytes}, localConn)
			if cw, ok := remoteConn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		go func() {
			defer copyWG.Done()
			_, _ = io.Copy(&countingWriter{w: localConn, counter: &s.downlinkBytes}, remoteConn)
			_ = localConn.CloseWrite()
		}()
		copyWG.Wait()
	}()
}

func (s *Stack) handleUDP(req *udp.ForwarderRequest) bool {
	if s.ctx.Err() != nil {
		return false
	}
	id := req.ID()
	dstAddr := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))

	var wq waiter.Queue
	ep, tcpipErr := req.CreateEndpoint(&wq)
	if tcpipErr != nil {
		return false
	}
	localConn := gonet.NewUDPConn(&wq, ep)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer localConn.Close()

		// In-process DNS hijacking on port 53 (FakeIP / protected resolver) without open ports.
		if id.LocalPort == 53 {
			s.serveDNSOverUDP(localConn)
			return
		}

		connCtx, cancelConn := context.WithCancel(s.ctx)
		defer cancelConn()
		remotePC, err := s.handler.DialUDP(connCtx, dstAddr)
		if err != nil {
			return
		}
		defer remotePC.Close()
		stopWatch := context.AfterFunc(connCtx, func() {
			_ = remotePC.Close()
			_ = localConn.Close()
		})
		defer stopWatch()

		remoteAddr, err := net.ResolveUDPAddr("udp", dstAddr)
		if err != nil {
			return
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 64*1024)
			for {
				_ = remotePC.SetReadDeadline(time.Now().Add(s.opts.UDPIdleTimeout))
				n, _, readErr := remotePC.ReadFrom(buf)
				if readErr != nil {
					return
				}
				if n > 0 {
					s.downlinkBytes.Add(uint64(n))
					if _, writeErr := localConn.Write(buf[:n]); writeErr != nil {
						return
					}
				}
			}
		}()

		buf := make([]byte, 64*1024)
		for {
			if s.ctx.Err() != nil {
				break
			}
			_ = localConn.SetReadDeadline(time.Now().Add(s.opts.UDPIdleTimeout))
			n, readErr := localConn.Read(buf)
			if readErr != nil {
				break
			}
			if n > 0 {
				s.uplinkBytes.Add(uint64(n))
				if _, writeErr := remotePC.WriteTo(buf[:n], remoteAddr); writeErr != nil {
					break
				}
			}
		}
		_ = remotePC.Close()
		<-done
	}()
	return true
}

func (s *Stack) serveDNSOverUDP(localConn *gonet.UDPConn) {
	buf := make([]byte, 4096)
	_ = localConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := localConn.Read(buf)
	if err != nil || n == 0 {
		return
	}
	s.uplinkBytes.Add(uint64(n))
	dnsCtx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	resp, err := s.handler.HandleDNS(dnsCtx, append([]byte(nil), buf[:n]...))
	cancel()
	if err != nil || len(resp) == 0 {
		return
	}
	s.downlinkBytes.Add(uint64(len(resp)))
	_, _ = localConn.Write(resp)
}

// Stats returns cumulative uplink and downlink byte counts forwarded through this TUN stack.
func (s *Stack) Stats() (uplinkBytes, downlinkBytes uint64) {
	return s.uplinkBytes.Load(), s.downlinkBytes.Load()
}

// Close tears down the gVisor netstack and waits for active forwarders to finish.
func (s *Stack) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.netstack.RemoveNIC(defaultNICID)
		s.netstack.Destroy()
		s.endpoint.Close()
		s.wg.Wait()
	})
	return nil
}

type countingWriter struct {
	w       io.Writer
	counter *atomic.Uint64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 {
		c.counter.Add(uint64(n))
	}
	return n, err
}
