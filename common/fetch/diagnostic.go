package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"
)

// Error identities only: never retain or serialize Error(), URLs, or certificates.
func transferFailure(err error) string {
	switch {
	case err == nil:
		return "NONE"
	case errors.Is(err, context.Canceled):
		return "CANCELLED"
	case errors.Is(err, context.DeadlineExceeded):
		return "TIMEOUT"
	case errors.Is(err, ErrPolicy):
		return "POLICY"
	case errors.Is(err, http.ErrSchemeMismatch):
		return "HTTP_IN_TLS"
	case errors.Is(err, syscall.ECONNRESET):
		return "RESET"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "REFUSED"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "NO_ROUTE"
	case errors.Is(err, os.ErrPermission):
		return "PERMISSION"
	case errors.Is(err, net.ErrClosed):
		return "CLOSED"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "TRUNCATED"
	case errors.Is(err, io.EOF):
		return "EOF"
	}
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return "CERTIFICATE"
	}
	var record tls.RecordHeaderError
	if errors.As(err, &record) {
		return "TLS_RECORD"
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return "TLS_ALERT"
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return "TIMEOUT"
	}
	return "OTHER"
}
