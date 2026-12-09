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
