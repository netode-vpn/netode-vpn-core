//go:build engine_singbox && (android || linux)

package netapi

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
)

type socketSnapshot struct {
	Sockets          int `json:"sockets"`
	TCPListeners     int `json:"tcp_listeners"`
	UnixListeners    int `json:"unix_listeners"`
	UDPUnconnected   int `json:"udp_bound_unconnected"`
	ClosedDuringScan int `json:"closed_during_scan"`
}

// SocketSnapshot inspects only this process, without exposing peers or paths.
func SocketSnapshot() (string, error) {
	snapshot, err := inspectSockets()
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(snapshot)
	return string(raw), err
}

func inspectSockets() (socketSnapshot, error) {
	var snapshot socketSnapshot
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return snapshot, err
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
		if err == syscall.ENOTSOCK {
			continue
		}
		if err == syscall.EBADF {
			snapshot.ClosedDuringScan++
			continue
		}
		if err != nil {
			return snapshot, err
		}
		snapshot.Sockets++
		address, err := syscall.Getsockname(fd)
		if err == syscall.EBADF {
			snapshot.ClosedDuringScan++
			continue
		}
		if err != nil {
			return snapshot, err
		}
		if kind == syscall.SOCK_STREAM {
			accept, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
			if err != nil {
				return snapshot, err
			}
			if accept != 0 {
				switch address.(type) {
				case *syscall.SockaddrInet4, *syscall.SockaddrInet6:
					snapshot.TCPListeners++
				case *syscall.SockaddrUnix:
					snapshot.UnixListeners++
				}
			}
		}
		if kind == syscall.SOCK_DGRAM {
			port := 0
			switch address := address.(type) {
			case *syscall.SockaddrInet4:
				port = address.Port
			case *syscall.SockaddrInet6:
				port = address.Port
			}
			if port > 0 {
				_, err := syscall.Getpeername(fd)
				if err == syscall.ENOTCONN {
					snapshot.UDPUnconnected++
				} else if err != nil {
					return snapshot, err
				}
			}
		}
	}
	return snapshot, nil
}

// CheckSocketSnapshot calibrates the diagnostic against actual owned sockets.
func CheckSocketSnapshot() error {
	before, err := inspectSockets()
	if err != nil {
		return err
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer udp.Close()
	after, err := inspectSockets()
	if err != nil {
		return err
	}
	if after.TCPListeners <= before.TCPListeners || after.UDPUnconnected <= before.UDPUnconnected {
		return fmt.Errorf("socket snapshot calibration failed")
	}
	return nil
}
