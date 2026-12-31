package fetch_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
)

func TestSupportV2ValidatorsAndParse(t *testing.T) {
	owner := "42"
	thumb := "abc1234567890abc1234567890abc1234567890abcd"
	attID := strings.Repeat("a", 32)
	shaHex := strings.Repeat("f", 64)

	listJSON, _ := json.Marshal(map[string]any{
		"v": 2, "account_scope": owner, "device_key_thumbprint": thumb,
		"tickets": []map[string]any{{
			"id": "10", "subject": "Ping", "status": "open", "delivery": "sent",
			"message_count": 2, "last_sender": "admin", "last_preview": "Fixed",
			"last_message_id": "20", "last_admin_message_id": "20",
			"last_at": 1798679000, "created_at": 1798670000, "attachment_count": 1,
		}},
	})
	if err := fetch.ValidateSupportV2Tickets(listJSON, owner, thumb); err != nil {
		t.Fatalf("expected valid v2 list, got %v", err)
	}
	if err := fetch.ValidateSupportV2Tickets(listJSON, "99", thumb); err == nil {
		t.Fatalf("expected owner mismatch to fail")
	}

	threadJSON, _ := json.Marshal(map[string]any{
		"v": 2, "account_scope": owner, "device_key_thumbprint": thumb,
		"ticket": map[string]any{
			"id": "10", "subject": "Ping", "status": "open", "delivery": "sent",
			"created_at": 1798670000, "last_at": 1798679000,
		},
		"messages": []map[string]any{{
			"id": "19", "sender": "user", "body": "", "delivery": "sent", "created_at": 1798670000,
			"attachments": []map[string]any{{
				"id": attID, "content_type": "image/jpeg", "size_bytes": 1024,
				"width": 640, "height": 480, "expired": false,
			}},
		}},
	})
	if err := fetch.ValidateSupportV2Thread(threadJSON, owner, thumb); err != nil {
		t.Fatalf("expected valid v2 thread, got %v", err)
	}

	uploadJSON, _ := json.Marshal(map[string]any{
		"v": 2, "account_scope": owner, "device_key_thumbprint": thumb,
		"attachment": map[string]any{
			"id": attID, "content_type": "image/jpeg", "size_bytes": 1024,
			"width": 640, "height": 480, "sha256": shaHex,
		},
	})
	if err := fetch.ValidateSupportV2AttachmentUpload(uploadJSON, owner, thumb); err != nil {
		t.Fatalf("expected valid upload response, got %v", err)
	}

	// Photo-only reply (empty message, 1 attachment) must parse cleanly.
	reqRaw, _ := json.Marshal(map[string]any{
		"operation": "support_v2_reply", "access": "tok", "refresh": "", "grant": "",
		"subscription_id": "", "idempotency_key": "11111111-2222-4333-8444-555555555555",
		"ticket_id": "10", "message": "", "attachment_ids": []string{attID},
	})
	if _, err := fetch.ParseMobile(reqRaw); err != nil {
		t.Fatalf("expected photo-only reply to parse, got %v", err)
	}
	// Empty message AND empty attachments must fail.
	badRaw, _ := json.Marshal(map[string]any{
		"operation": "support_v2_reply", "access": "tok", "refresh": "", "grant": "",
		"subscription_id": "", "idempotency_key": "11111111-2222-4333-8444-555555555555",
		"ticket_id": "10", "message": "   ", "attachment_ids": []string{},
	})
	if _, err := fetch.ParseMobile(badRaw); err == nil {
		t.Fatalf("expected empty message with no attachments to fail")
	}
}

func TestSupportV2UploadAndDownloadEndToEnd(t *testing.T) {
	owner := "7"
	thumb := "thumb-v2"
	attID := strings.Repeat("b", 32)
	sampleJpeg := append([]byte{0xff, 0xd8, 0xff, 0xe0}, bytes.Repeat([]byte{0x42}, 64)...)
	sum := sha256.Sum256(sampleJpeg)
	shaHex := hex.EncodeToString(sum[:])

	tmpFile := filepath.Join(t.TempDir(), "upload.jpg")
	if err := os.WriteFile(tmpFile, sampleJpeg, 0o600); err != nil {
		t.Fatal(err)
	}

	var uploaded []byte
	srv, ca, pin := server(t, "backup-api.netode.xyz", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == fetch.SupportV2AttachmentsPath:
			if r.Header.Get("Content-Type") != "image/jpeg" {
				t.Errorf("unexpected Content-Type: %s", r.Header.Get("Content-Type"))
			}
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			uploaded = buf.Bytes()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"v": 2, "account_scope": owner, "device_key_thumbprint": thumb,
				"attachment": map[string]any{
					"id": attID, "content_type": "image/jpeg", "size_bytes": len(uploaded),
					"width": 100, "height": 100, "sha256": shaHex,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == fetch.SupportV2AttachmentsPath+"/"+attID:
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(sampleJpeg)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	edge := fetch.Edge{ID: "backup", ServerName: "backup-api.netode.xyz", Addresses: []string{"93.184.216.34"}, Pins: []string{pin}}
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	sign := func(method, target, access, nonce string) (string, error) { return "dpop-proof", nil }

	uploadClient := fetch.Client{
		MobileRealm: "production",
		Edges:       []fetch.Edge{edge},
		Roots:       roots,
		DirectDial:  dial,
		Validate: func(body []byte, _ profile.Endpoint) error {
			return fetch.ValidateSupportV2AttachmentUpload(body, owner, thumb)
		},
	}
	res := uploadClient.RunMobile(context.Background(), fetch.MobileRequest{
		Operation:   "support_v2_upload_attachment",
		Access:      "access-token",
		UploadPath:  tmpFile,
		ContentType: "image/jpeg",
	}, sign)
	if res.Code != "OK" {
		t.Fatalf("expected upload OK, got %+v", res)
	}
	if !bytes.Equal(uploaded, sampleJpeg) {
		t.Fatalf("uploaded bytes mismatch")
	}

	downloadClient := fetch.Client{
		MobileRealm: "production",
		Edges:       []fetch.Edge{edge},
		Roots:       roots,
		DirectDial:  dial,
		Validate: func(body []byte, _ profile.Endpoint) error {
			return fetch.ValidateSupportV2AttachmentBinary(body)
		},
	}
	dl := downloadClient.RunMobile(context.Background(), fetch.MobileRequest{
		Operation:    "support_v2_download_attachment",
		Access:       "access-token",
		AttachmentID: attID,
	}, sign)
	if dl.Code != "OK" {
		t.Fatalf("expected download OK, got %+v", dl)
	}
	if !bytes.Equal(dl.Body, sampleJpeg) {
		t.Fatalf("downloaded bytes mismatch")
	}
}
