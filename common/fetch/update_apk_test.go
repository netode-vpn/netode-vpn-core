package fetch_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/update"
)

func apkDownloadFixture(t *testing.T, body string, handler func(http.ResponseWriter, *http.Request)) (fetch.Client, update.Artifact, *os.File) {
	t.Helper()
	endpoint, ca, pin := server(t, "api.example", handler)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	client := fetch.Client{
		MobileRealm: "production", Roots: roots,
		Edges: []fetch.Edge{{ID: "api", ServerName: "api.example",
			Addresses: []string{"93.184.216.34", "93.184.216.35"}, Pins: []string{pin}}},
		DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", endpoint.Listener.Addr().String())
		},
	}
	artifact := update.Artifact{PackageID: "xyz.netode.app", Channel: "direct", Platform: "android",
		ABI: "arm64-v8a", Version: "2.0", VersionCode: 2, MinSDK: 26,
		Size: int64(len(body)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body))),
		SigningLineage: []string{strings.Repeat("a", 64)}}
	file, err := os.Create(filepath.Join(t.TempDir(), "download.part"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return client, artifact, file
}

func TestAPKDownloadResumesThroughAnotherPinnedAddress(t *testing.T) {
	const body = "a complete test package"
	const split = 9
	var hits atomic.Int32
	client, artifact, file := apkDownloadFixture(t, body, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != fmt.Sprintf("/api/m/v1/app/apk/%x.apk", sha256.Sum256([]byte(body))) ||
			req.Method != http.MethodGet || req.Header.Get("Authorization") != "" {
			t.Error("incorrect APK request")
		}
		w.Header().Set("Content-Type", "application/vnd.android.package-archive")
		if hits.Add(1) == 1 {
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			io.WriteString(w, body[:split])
			return
		}
		if got := req.Header.Get("Range"); got != fmt.Sprintf("bytes=%d-", split) {
			t.Errorf("incorrect resume offset: %s", got)
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", split, len(body)-1, len(body)))
		w.WriteHeader(http.StatusPartialContent)
		io.WriteString(w, body[split:])
	})
	if code := client.DownloadAPK(context.Background(), artifact, file); code != "OK" || hits.Load() != 2 {
		t.Fatalf("download did not resume: %s (%d requests)", code, hits.Load())
	}
}

func TestAPKDownloadRestartsAfterCompleteCorruptPayload(t *testing.T) {
	const body = "signed package bytes"
	var hits atomic.Int32
	client, artifact, file := apkDownloadFixture(t, body, func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Range") != "" {
			t.Error("corrupted payload was used as a resume prefix")
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if hits.Add(1) == 1 {
			io.WriteString(w, "X"+body[1:])
			return
		}
		io.WriteString(w, body)
	})
	if code := client.DownloadAPK(context.Background(), artifact, file); code != "OK" || hits.Load() != 2 {
		t.Fatalf("download did not retry the corrupt package: %s (%d requests)", code, hits.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := client.DownloadAPK(ctx, artifact, file); code != "FETCH_CANCELLED" || hits.Load() != 2 {
		t.Fatalf("cancelled download sent a request: %s (%d requests)", code, hits.Load())
	}
}
