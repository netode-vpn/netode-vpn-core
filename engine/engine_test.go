package engine_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"netode.local/netcore/engine"
)

type stubEngine struct {
	name string
}

func (s *stubEngine) Name() string    { return s.name }
func (s *stubEngine) Version() string { return "0.0.1-test" }
func (s *stubEngine) Caps() engine.EngineCaps {
	return engine.EngineCaps{
		Name:           s.name,
		Version:        "0.0.1-test",
		License:        "MPL-2.0",
		Protocols:      []engine.ProtocolKind{engine.ProtocolVLESSRealityTCP},
		Transports:     []engine.TransportKind{engine.TransportTCP},
		SupportsFakeIP: true,
		SupportsGVisor: true,
	}
}
func (s *stubEngine) SupportedProtocols() []engine.ProtocolKind {
	return s.Caps().Protocols
}
func (s *stubEngine) ComposeConfig(cfg engine.NeutralConfig) ([]byte, error) {
	if err := engine.ValidateNeutralConfig(cfg); err != nil {
		return nil, err
	}
	return []byte(`{}`), nil
}
func (s *stubEngine) Start(context.Context, engine.TunDevice, engine.NeutralConfig, engine.PlatformHooks) error {
	return nil
}
func (s *stubEngine) Stop() error { return nil }
func (s *stubEngine) DialOutbound(context.Context, engine.OutboundSpec, string, engine.PlatformHooks) (net.Conn, error) {
	return nil, errors.New("not implemented")
}
func (s *stubEngine) DialPacketOutbound(context.Context, engine.OutboundSpec, string, engine.PlatformHooks) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}
func (s *stubEngine) Stats() engine.Stats { return engine.Stats{EngineName: s.name} }

func TestValidateNeutralConfig(t *testing.T) {
	valid := engine.NeutralConfig{
		ProfileKind: "account",
		ProfileID:   "sub-1",
		Outbound: engine.OutboundSpec{
			Tag:      "proxy",
			Protocol: engine.ProtocolVLESSRealityTCP,
			Server:   "192.0.2.1",
			Port:     443,
		},
		DNS: engine.DNSSpec{
			FakeIPEnabled:  true,
			FakeIPv4Range:  engine.DefaultFakeIPv4Range,
			DirectResolver: "local",
			TunnelResolver: "https://dns.google/dns-query",
		},
		MTU:        1400,
		TunAddress: "100.98.12.1/30",
	}
	if err := engine.ValidateNeutralConfig(valid); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}

	noFakeIP := valid
	noFakeIP.DNS.FakeIPEnabled = false
	if !errors.Is(engine.ValidateNeutralConfig(noFakeIP), engine.ErrInvalidConfig) {
		t.Fatal("expected FakeIP requirement error")
	}

	for _, badDNS := range []string{"1.1.1.1", "udp://1.1.1.1:53", "tcp://1.1.1.1:53"} {
		bad := valid
		bad.DNS.DirectResolver = badDNS
		if !errors.Is(engine.ValidateNeutralConfig(bad), engine.ErrInvalidConfig) {
			t.Fatalf("expected forbidden DNS error for %q", badDNS)
		}
	}
}

func TestRegistry(t *testing.T) {
	engine.Register("stub-test", func() engine.Engine { return &stubEngine{name: "stub-test"} })
	got, err := engine.ByName("stub-test")
	if err != nil {
		t.Fatalf("ByName failed: %v", err)
	}
	if got.Name() != "stub-test" || !got.Caps().SupportsProtocol(engine.ProtocolVLESSRealityTCP) {
		t.Fatalf("unexpected stub engine: %+v", got.Caps())
	}
	if _, err := engine.ByName("does-not-exist"); !errors.Is(err, engine.ErrEngineNotFound) {
		t.Fatalf("expected ErrEngineNotFound, got %v", err)
	}
}
