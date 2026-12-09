package routing

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/netip"

	"netode.local/netcore/engine"
)

// embeddedRussianDirectSuffixes is the built-in Russian direct-routing preset
// enabled by default for standalone classic and Netode profiles (§7B.3A, D17).
// All entries are normalized lowercase ASCII/punycode domain suffixes.
var embeddedRussianDirectSuffixes = []string{
	"ru",
	"su",
	"xn--p1ai", // .рф
	"gosuslugi.ru",
	"sberbank.ru",
	"tbank.ru",
	"tinkoff.ru",
	"vtb.ru",
	"alfabank.ru",
	"gazprombank.ru",
	"raiffeisen.ru",
	"ozon.ru",
	"wildberries.ru",
	"yandex.ru",
	"ya.ru",
	"yandex.net",
	"yastatic.net",
	"vk.com",
	"vk.ru",
	"userapi.com",
	"mail.ru",
	"ok.ru",
	"avito.ru",
	"kinopoisk.ru",
	"rzd.ru",
	"mos.ru",
	"nalog.gov.ru",
	"cbr.ru",
	"2gis.ru",
	"mts.ru",
	"megafon.ru",
	"beeline.ru",
	"tele2.ru",
	"t2.ru",
	"rostelecom.ru",
	"rt.ru",
	"rutube.ru",
	"dzen.ru",
	"ivi.ru",
	"okko.tv",
	"wink.ru",
	"cian.ru",
	"hh.ru",
	"auto.ru",
	"lamoda.ru",
	"dns-shop.ru",
	"mvideo.ru",
	"citilink.ru",
	"pochta.ru",
	"cdek.ru",
	"aeroflot.ru",
	"s7.ru",
	"pobeda.aero",
}

// EmbeddedRussianDirectSuffixes returns a fresh copy of the embedded RU direct domain suffixes.
func EmbeddedRussianDirectSuffixes() []string {
	out := make([]string, len(embeddedRussianDirectSuffixes))
	copy(out, embeddedRussianDirectSuffixes)
	return out
}

// DefaultRussianDirectRouting returns the default engine-neutral RoutingConfig
// with the embedded RU direct preset enabled and IPv6 rejected.
func DefaultRussianDirectRouting() engine.RoutingConfig {
	return engine.RoutingConfig{
		RussianDirectEnabled: true,
		DirectDomainSuffixes: EmbeddedRussianDirectSuffixes(),
		RejectIPv6:           true,
	}
}

// DefaultNeutralDNS returns the mandatory engine-neutral DNS specification:
// FakeIP (198.18.0.0/15) + system/local direct bootstrap DNS + protected DoH tunnel resolver.
// Never uses open udp://1.1.1.1:53 or tcp://1.1.1.1:53 (GEMINI.md §5).
func DefaultNeutralDNS() engine.DNSSpec {
	return engine.DNSSpec{
		FakeIPEnabled:  true,
		FakeIPv4Range:  engine.DefaultFakeIPv4Range,
		DirectResolver: "local",
		TunnelResolver: "https://1.1.1.1/dns-query",
	}
}

// RandomTunAddress generates a RFC 6598 /30 TUN IPv4 host address inside 100.64.0.0/10
// (e.g. "100.73.142.1/30"). If seed is non-empty, the address is derived deterministically
// per installation; if seed is empty, crypto/rand is used.
func RandomTunAddress(seed []byte) string {
	var entropy [4]byte
	if len(seed) > 0 {
		sum := sha256.Sum256(append([]byte("netode-tun-addr-v1\x00"), seed...))
		copy(entropy[:], sum[:4])
	} else {
		_, _ = rand.Read(entropy[:])
	}
	// Second octet in [65..126] (strictly inside 100.64.0.0/10, avoiding 100.64.x and 100.127.x).
	second := 65 + int(entropy[0])%62
	// Avoid static legacy 100.96.x collision just in case.
	if second == 96 {
		second = 97
	}
	// Third octet in [1..254].
	third := 1 + int(entropy[1])%254
	// Fourth octet: host .1 of a /30 block (1, 5, 9, ..., 249).
	fourth := (int(entropy[2])%63)*4 + 1
	addr := fmt.Sprintf("100.%d.%d.%d/30", second, third, fourth)
	if _, err := netip.ParsePrefix(addr); err != nil {
		return "100.65.1.1/30"
	}
	return addr
}
