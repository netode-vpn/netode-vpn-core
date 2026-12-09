package fetch

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"time"

	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/update"
)

// DownloadAPK uses the pinned mobile transport and resumes only the same signed
// content address. The caller owns the private file and must discard it on failure.
func (c Client) DownloadAPK(ctx context.Context, artifact update.Artifact, file *os.File) string {
	path, err := artifact.APKPath()
	if err != nil || c.Roots == nil || c.MobileRealm != "production" || c.DirectDial == nil ||
		len(c.Edges) < 1 || len(c.Edges) > 8 || len(c.Nodes) > 3 || (len(c.Nodes) > 0 && c.Dial == nil) ||
		ValidateMobileRealm("production", "api_health", c.Edges) != nil {
		return "FETCH_POLICY_REJECTED"
	}
	for _, edge := range c.Edges {
		if edge.Validate() != nil {
			return "FETCH_POLICY_REJECTED"
		}
	}
	for _, node := range c.Nodes {
		if _, err := node.Compose(); err != nil {
			return "FETCH_POLICY_REJECTED"
		}
	}
	if file.Truncate(0) != nil {
		return "UPDATE_STORAGE_FAILED"
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	count := 0
	for _, node := range append([]profile.Endpoint{{}}, c.Nodes...) {
		for addressIndex := 0; addressIndex < 4; addressIndex++ {
			for _, edge := range c.Edges {
				if ctx.Err() != nil {
					return contextCode(ctx)
				}
				if addressIndex >= len(edge.Addresses) {
					continue
				}
				if count == 12 {
					return "FETCH_UNAVAILABLE"
				}
				count++
				offset, err := file.Seek(0, io.SeekEnd)
				if err != nil {
					return "UPDATE_STORAGE_FAILED"
				}
				attempt, stop := context.WithTimeout(ctx, 90*time.Second)
				status, transferErr := c.streamAPK(attempt, file, path, artifact.Size, offset, node, edge, edge.Addresses[addressIndex])
				stop()
				if ctx.Err() != nil {
					return contextCode(ctx)
				}
				if status == http.StatusTooManyRequests {
					return "RATE_LIMITED"
				}
				if transferErr != nil {
					if info, err := file.Stat(); err != nil {
						return "UPDATE_STORAGE_FAILED"
					} else if info.Size() < artifact.Size {
						continue
					}
				} else if _, err = file.Seek(0, io.SeekStart); err != nil {
					return "UPDATE_STORAGE_FAILED"
				} else if artifact.VerifyBytes(file) == nil && ctx.Err() == nil {
					if file.Sync() != nil {
						return "UPDATE_STORAGE_FAILED"
					}
					return "OK"
				}
				// A full but invalid payload must never become a resume prefix.
				if file.Truncate(0) != nil {
					return "UPDATE_STORAGE_FAILED"
				}
			}
		}
	}
	return "FETCH_UNAVAILABLE"
}

func (c Client) streamAPK(ctx context.Context, file *os.File, path string, size, offset int64,
	node profile.Endpoint, edge Edge, ip string) (int, error) {
	transport := c.transport(ctx, node, edge, ip)
	transport.ResponseHeaderTimeout = 8 * time.Second
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+edge.ServerName+path, nil)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Accept-Encoding", "identity")
	if offset > 0 {
		request.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	status := response.StatusCode
	media, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if (media != "application/vnd.android.package-archive" && media != "application/octet-stream") ||
		(response.Header.Get("Content-Encoding") != "" && response.Header.Get("Content-Encoding") != "identity") {
		return status, ErrPolicy
	}
	switch status {
	case http.StatusOK:
		if response.Header.Get("Content-Range") != "" || (response.ContentLength >= 0 && response.ContentLength != size) {
			return status, ErrPolicy
		}
		if _, err = file.Seek(0, io.SeekStart); err != nil {
			return status, err
		}
		if err = file.Truncate(0); err != nil {
			return status, err
		}
		offset = 0
	case http.StatusPartialContent:
		if offset <= 0 || offset >= size ||
			response.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", offset, size-1, size) ||
			(response.ContentLength >= 0 && response.ContentLength != size-offset) {
			return status, ErrPolicy
		}
	default:
		return status, ErrPolicy
	}
	count, err := io.Copy(file, io.LimitReader(response.Body, size-offset+1))
	if err == nil && count != size-offset {
		err = update.ErrAPK
	}
	return status, err
}
