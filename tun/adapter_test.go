package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type mockHandler struct {
	dnsCalls atomic.Int32
	udpCalls atomic.Int32
}

func (m *mockHandler) DialTCP(context.Context, string) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (m *mockHandler) DialUDP(context.Context, string) (net.PacketConn, error) {
	m.udpCalls.Add(1)
	return nil, net.ErrClosed
}

func (m *mockHandler) HandleDNS(_ context.Context, query []byte) ([]byte, error) {
	m.dnsCalls.Add(1)
	// Echo query with QR response flag set so we can verify round-trip over TUN.
	resp := append([]byte(nil), query...)
	if len(resp) >= 4 {
		resp[2] |= 0x80
	}
	return resp, nil
}

func buildIPv4UDPPacket(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	totalLen := header.IPv4MinimumSize + udpLen
	pkt := make([]byte, totalLen)

	ipHdr := header.IPv4(pkt[:header.IPv4MinimumSize])
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(srcIP),
		DstAddr:     tcpip.AddrFrom4(dstIP),
	})
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())

	udpHdr := header.UDP(pkt[header.IPv4MinimumSize:])
	udpHdr.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(pkt[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)

	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, tcpip.AddrFrom4(srcIP), tcpip.AddrFrom4(dstIP), uint16(udpLen))
	xsum = checksum.Checksum(pkt[header.IPv4MinimumSize:], xsum)
	udpHdr.SetChecksum(^xsum)
	return pkt
}

func TestGVisorTunStackInterceptsDNSAndTracksBytes(t *testing.T) {
	ep := channel.New(64, 1400, "")
	handler := &mockHandler{}
	st, err := NewFromLinkEndpoint(ep, Options{
		MTU:          1400,
		Inet4Address: "100.70.1.1/30",
		RejectIPv6:   true,
	}, handler)
	if err != nil {
		t.Fatalf("NewFromLinkEndpoint failed: %v", err)
	}
	defer st.Close()

	// Build a minimal DNS query payload (12-byte header).
	query := make([]byte, 12)
	binary.BigEndian.PutUint16(query[0:2], 0x1234)
	pktBytes := buildIPv4UDPPacket([4]byte{100, 70, 1, 2}, [4]byte{8, 8, 8, 8}, 54321, 53, query)

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pktBytes),
	})
	ep.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	outPkt := ep.ReadContext(ctx)
	if outPkt == nil {
		t.Fatal("timed out waiting for DNS reply packet from gVisor TUN stack")
	}
	defer outPkt.DecRef()

	rawOut := outPkt.ToView().AsSlice()
	if len(rawOut) < header.IPv4MinimumSize+header.UDPMinimumSize+12 {
		t.Fatalf("reply packet too short: %d bytes", len(rawOut))
	}
	replyPayload := rawOut[header.IPv4MinimumSize+header.UDPMinimumSize:]
	expected := append([]byte(nil), query...)
	expected[2] |= 0x80
	if !bytes.Equal(replyPayload, expected) {
		t.Fatalf("unexpected DNS reply payload: got %x want %x", replyPayload, expected)
	}
	if handler.dnsCalls.Load() != 1 {
		t.Fatalf("expected 1 HandleDNS call, got %d", handler.dnsCalls.Load())
	}
	up, down := st.Stats()
	if up == 0 || down == 0 {
		t.Fatalf("expected non-zero byte counters, got up=%d down=%d", up, down)
	}
}

type ctxTrackingTCPHandler struct {
	mockHandler
	dialCtxCh chan context.Context
}

func (h *ctxTrackingTCPHandler) DialTCP(ctx context.Context, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	h.dialCtxCh <- ctx
	go func() {
		defer c2.Close()
		buf := make([]byte, 64)
		n, err := c2.Read(buf)
		if err == nil && n > 0 && ctx.Err() == nil {
			_, _ = c2.Write(buf[:n])
		}
	}()
	return c1, nil
}

func buildIPv4TCPSynPacket(srcIP, dstIP [4]byte, srcPort, dstPort uint16, seq uint32) []byte {
	tcpLen := header.TCPMinimumSize
	totalLen := header.IPv4MinimumSize + tcpLen
	pkt := make([]byte, totalLen)
	ipHdr := header.IPv4(pkt[:header.IPv4MinimumSize])
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(srcIP),
		DstAddr:     tcpip.AddrFrom4(dstIP),
	})
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	tcpHdr := header.TCP(pkt[header.IPv4MinimumSize:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seq,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, tcpip.AddrFrom4(srcIP), tcpip.AddrFrom4(dstIP), uint16(tcpLen))
	xsum = checksum.Checksum(pkt[header.IPv4MinimumSize:], xsum)
	tcpHdr.SetChecksum(^xsum)
	return pkt
}

func TestGVisorTunStackKeepsDialTCPContextAliveForStreamLifetime(t *testing.T) {
	ep := channel.New(64, 1400, "")
	handler := &ctxTrackingTCPHandler{dialCtxCh: make(chan context.Context, 1)}
	st, err := NewFromLinkEndpoint(ep, Options{
		MTU:          1400,
		Inet4Address: "100.70.2.1/30",
		RejectIPv6:   true,
	}, handler)
	if err != nil {
		t.Fatalf("NewFromLinkEndpoint failed: %v", err)
	}
	defer st.Close()

	syn := buildIPv4TCPSynPacket([4]byte{100, 70, 2, 2}, [4]byte{198, 18, 0, 10}, 51000, 443, 100)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(syn)})
	ep.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	synAckPkt := ep.ReadContext(ctx)
	if synAckPkt == nil {
		t.Fatal("timed out waiting for SYN-ACK")
	}
	rawSynAck := synAckPkt.ToView().AsSlice()
	srvSeq := header.TCP(rawSynAck[header.IPv4MinimumSize:]).SequenceNumber()
	synAckPkt.DecRef()

	ack := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ipHdr := header.IPv4(ack[:header.IPv4MinimumSize])
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(ack)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{100, 70, 2, 2}),
		DstAddr:     tcpip.AddrFrom4([4]byte{198, 18, 0, 10}),
	})
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	tcpHdr := header.TCP(ack[header.IPv4MinimumSize:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    51000,
		DstPort:    443,
		SeqNum:     101,
		AckNum:     srvSeq + 1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, tcpip.AddrFrom4([4]byte{100, 70, 2, 2}), tcpip.AddrFrom4([4]byte{198, 18, 0, 10}), header.TCPMinimumSize)
	tcpHdr.SetChecksum(^checksum.Checksum(ack[header.IPv4MinimumSize:], xsum))
	ackBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(ack)})
	ep.InjectInbound(ipv4.ProtocolNumber, ackBuf)
	ackBuf.DecRef()

	select {
	case dialCtx := <-handler.dialCtxCh:
		time.Sleep(50 * time.Millisecond)
		if dialCtx.Err() != nil {
			t.Fatalf("DialTCP context was prematurely cancelled while TCP stream is still open: %v", dialCtx.Err())
		}
		_ = st.Close()
		select {
		case <-dialCtx.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("DialTCP context was not cancelled on Stack.Close()")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for DialTCP")
	}
}
