// lab-fixture writes private laboratory vectors; it never connects to a node.
package main

import (
	"encoding/json"
	"flag"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/internal/labfixture"
	"os"
	"time"
)

func main() {
	rootOnly := flag.Bool("root", false, "print public debug root")
	profilePath := flag.String("profile", "", "private lab endpoint file")
	out := flag.String("output", "", "private output file")
	sequence := flag.Uint64("sequence", 10, "laboratory profile sequence")
	version := flag.Uint64("trust-version", 1, "laboratory delegation version")
	flag.Parse()
	if *rootOnly {
		raw, _ := json.Marshal(labfixture.Root())
		os.Stdout.Write(raw)
		return
	}
	if *out == "" {
		panic("output path required")
	}
	if *sequence < 2 || *sequence > 1000 || *version < 1 {
		panic("invalid fixture version")
	}
	p := labfixture.Endpoint()
	if *profilePath != "" {
		raw, e := os.ReadFile(*profilePath)
		if e != nil {
			panic("profile read failed")
		}
		if _, e = profile.ComposeLab(raw); e != nil {
			panic("profile invalid")
		}
		if json.Unmarshal(raw, &p) != nil {
			panic("profile decode failed")
		}
	}
	now := time.Now().UTC()
	bundle := labfixture.Bundle(now, p)
	request := func(id, op string, raw []byte) json.RawMessage {
		return labfixture.Request(id, op, map[string]any{"envelope": json.RawMessage(raw)})
	}
	fixtures := map[string]any{"trust": request("trust-test", "install_trust", labfixture.Delegation(now, *version, []string{})), "profile": request("profile-test", "install_profile", labfixture.Profile(now, *sequence, bundle, labfixture.Scope())), "older": request("rollback-test", "install_profile", labfixture.Profile(now, *sequence-1, bundle, labfixture.Scope()))}
	alternate := bundle
	alternate.OfflineUntil--
	fixtures["conflict"] = request("conflict-test", "install_profile", labfixture.Profile(now, *sequence, alternate, labfixture.Scope()))
	raw, e := json.Marshal(fixtures)
	if e != nil {
		panic("fixture encode failed")
	}
	if os.WriteFile(*out, raw, 0600) != nil {
		panic("fixture write failed")
	}
}
