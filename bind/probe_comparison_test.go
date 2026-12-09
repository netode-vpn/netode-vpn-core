//go:build engine_singbox

package netapi

import (
	"context"
	"testing"
)

func TestProbeComparisonOptInRejectsSelectionAndLateChanges(t *testing.T) {
	for _, mode := range []string{"allowed", "connect", "missing-current", "running", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := ProbeSession{ctx: ctx, current: "active"}
			switch mode {
			case "connect":
				s.connect = true
			case "missing-current":
				s.current = ""
			case "running":
				s.ran = true
			case "cancelled":
				cancel()
			}
			err := s.EnableCurrentComparison()
			if (err == nil) != (mode == "allowed") || s.compareCurrent != (mode == "allowed") {
				t.Fatal("comparison gate bypassed", mode)
			}
		})
	}
}
