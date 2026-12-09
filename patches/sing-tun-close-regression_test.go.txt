//go:build with_gvisor

package tun

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/loopback"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
)

type netodeDialResult struct {
	conn *gonet.TCPConn
	err  error
}

// Real TCP forwarder over an in-memory NIC: no host sockets, unsafe fields or mocks.
func netodePendingConnection(t *testing.T) (*gLazyConn, <-chan netodeDialResult) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	if err := s.CreateNIC(1, loopback.New()); err != nil {
		t.Fatal(err)
	}
	addr := tcpip.AddrFrom4([4]byte{127, 0, 0, 1})
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: addr.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	requests := make(chan *tcp.ForwarderRequest, 1)
	f := tcp.NewForwarder(s, 0, 1, func(r *tcp.ForwarderRequest) { requests <- r })
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, f.HandlePacket)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	dialed := make(chan netodeDialResult, 1)
	go func() {
		conn, err := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{NIC: 1, Addr: addr, Port: 443}, ipv4.ProtocolNumber)
		dialed <- netodeDialResult{conn, err}
	}()
	var c *gLazyConn
	t.Cleanup(func() {
		cancel()
		if c != nil && !c.handshakeDone {
			c.request.Complete(false)
		}
		s.Close()
		s.Wait()
		select {
		case result := <-dialed:
			if result.conn != nil {
				_ = result.conn.Close()
			}
		default:
		}
	})
	select {
	case request := <-requests:
		c = &gLazyConn{parentCtx: ctx, stack: s, request: request}
		return c, dialed
	case <-ctx.Done():
		t.Fatal("in-memory forwarder request not received")
		return nil, nil
	}
}

func TestNetodeLazyFirstCloseReleasesMutex(t *testing.T) {
	for _, method := range []string{"Close", "CloseRead", "CloseWrite"} {
		t.Run(method, func(t *testing.T) {
			c, dialed := netodePendingConnection(t)
			var err error
			switch method {
			case "Close":
				err = c.Close()
			case "CloseRead":
				err = c.CloseRead()
			case "CloseWrite":
				err = c.CloseWrite()
			}
			if err != nil {
				t.Fatal(err)
			}
			if !c.handshakeAccess.TryLock() {
				t.Fatal(method + " first close retained handshakeAccess")
			}
			c.handshakeAccess.Unlock()
			if !c.handshakeDone || !errors.Is(c.handshakeErr, net.ErrClosed) {
				t.Fatal("closed handshake state lost")
			}
			if c.ReaderReplaceable() || c.WriterReplaceable() {
				t.Fatal("closed connection marked replaceable")
			}
			for i := 0; i < 3; i++ {
				if c.Close() != nil || c.CloseRead() != nil || c.CloseWrite() != nil {
					t.Fatal("repeated close failed")
				}
			}
			if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
				t.Fatal("read after close lost error")
			}
			if _, err := c.Write([]byte{1}); !errors.Is(err, net.ErrClosed) {
				t.Fatal("write after close lost error")
			}
			select {
			case result := <-dialed:
				if result.conn != nil {
					_ = result.conn.Close()
				}
				if result.err == nil {
					t.Fatal("rejected handshake unexpectedly connected")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("rejected handshake did not release dialer")
			}
		})
	}
}

func TestNetodeLazySuccessfulCloseWritePreservesRead(t *testing.T) {
	c, dialed := netodePendingConnection(t)
	if err := c.HandshakeContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	var peer *gonet.TCPConn
	select {
	case result := <-dialed:
		if result.err != nil {
			t.Fatal(result.err)
		}
		peer = result.conn
	case <-time.After(3 * time.Second):
		t.Fatal("in-memory handshake did not finish")
	}
	defer peer.Close()
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	var data [1]byte
	if _, err := io.ReadFull(c, data[:]); err != nil || data[0] != 42 {
		t.Fatal("CloseWrite closed the read side")
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(data[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("peer did not receive FIN: %v", err)
	}
	if _, err := c.Write([]byte{1}); err == nil {
		t.Fatal("write after CloseWrite succeeded")
	}
}

func TestNetodeLazyCloseUnlocksAfterConcurrentHandshakeFailure(t *testing.T) {
	for _, method := range []string{"Close", "CloseRead", "CloseWrite"} {
		t.Run(method, func(t *testing.T) {
			c := &gLazyConn{}
			c.handshakeAccess.Lock()
			done := make(chan struct{})
			go func() {
				defer close(done)
				switch method {
				case "Close":
					_ = c.Close()
				case "CloseRead":
					_ = c.CloseRead()
				case "CloseWrite":
					_ = c.CloseWrite()
				}
			}()
			deadline := time.Now().Add(2 * time.Second)
			blocked := false
			for time.Now().Before(deadline) {
				buffer := make([]byte, 1<<20)
				n := runtime.Stack(buffer, true)
				for _, goroutine := range strings.Split(string(buffer[:n]), "\n\n") {
					if strings.Contains(goroutine, "(*gLazyConn)."+method+"(") && strings.Contains(goroutine, ".lockSlow(") {
						blocked = true
						break
					}
				}
				if blocked {
					break
				}
				time.Sleep(time.Millisecond)
			}
			// Reproduce completion with an error while Close waits on the handshake owner.
			// The completed-error branch does not access a ForwarderRequest or a real NIC.
			c.handshakeErr = net.ErrClosed
			c.handshakeDone = true
			c.handshakeAccess.Unlock()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("close did not return")
			}
			if !blocked {
				t.Fatal("could not establish the intended interleaving")
			}
			if !c.handshakeAccess.TryLock() {
				t.Fatal(method + " returned while holding handshakeAccess")
			}
			c.handshakeAccess.Unlock()
		})
	}
}
