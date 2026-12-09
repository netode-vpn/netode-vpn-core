package fetch

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestTransferFailureUsesErrorIdentityWithoutPrivateText(t *testing.T) {
	const secret = "private-token-and-destination"
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"cancel", context.Canceled, "CANCELLED"}, {"deadline", context.DeadlineExceeded, "TIMEOUT"},
		{"pin", ErrPolicy, "POLICY"}, {"reset", syscall.ECONNRESET, "RESET"},
		{"refused", syscall.ECONNREFUSED, "REFUSED"}, {"network", syscall.ENETUNREACH, "NO_ROUTE"},
		{"host", syscall.EHOSTUNREACH, "NO_ROUTE"}, {"permission", os.ErrPermission, "PERMISSION"},
		{"closed", net.ErrClosed, "CLOSED"}, {"short", io.ErrUnexpectedEOF, "TRUNCATED"}, {"eof", io.EOF, "EOF"},
		{"certificate", &tls.CertificateVerificationError{Err: errors.New(secret)}, "CERTIFICATE"},
		{"record", tls.RecordHeaderError{Msg: secret}, "TLS_RECORD"}, {"alert", tls.AlertError(40), "TLS_ALERT"},
		{"http-in-tls", http.ErrSchemeMismatch, "HTTP_IN_TLS"},
		{"unknown", errors.New(secret), "OTHER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := &url.Error{Op: "GET", URL: "https://" + secret, Err: &net.OpError{Op: "dial", Net: "tcp", Err: tc.err}}
			got := TransferDiagnostic{Stage: "TLS", Failure: transferFailure(wrapped)}
			if got.Failure != tc.want {
				t.Fatalf("want %s, got %s", tc.want, got.Failure)
			}
			raw, err := json.Marshal(got)
			if err != nil || strings.Contains(string(raw), secret) || strings.Contains(string(raw), "https://") {
				t.Fatal("private error text reached diagnostic")
			}
		})
	}
	if transferFailure(nil) != "NONE" {
		t.Fatal("successful transfer mislabeled")
	}
}
