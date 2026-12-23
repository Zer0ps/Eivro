package main

/*
#include <stdint.h>
int eivroProtect(int fd);
*/
import "C"

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	xnet "github.com/xtls/xray-core/common/net"
	xsession "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"io"
	"net"
	"net/http"
	"runtime/debug"
	"syscall"
	"time"
	"unsafe"
)

func protect(fd int) bool {
	return C.eivroProtect(C.int(fd)) != 0
}

// No backend error text crosses JNI: Go configuration errors may contain secrets.
//
//export eivroRun
func eivroRun(data *C.char, length, fd C.int) (result C.int) {
	defer func() {
		if recover() != nil {
			result = 1
		}
	}()
	if length <= 0 || length > 1024*1024 || data == nil {
		return 1
	}
	input := C.GoBytes(unsafe.Pointer(data), length)
	defer clear(input)
	if fd < 0 {
		if _, err := core.LoadConfig("json", bytes.NewReader(input)); err != nil {
			return 1
		}
		return 0
	}
	if startSession(input, int(fd)) != nil {
		return 1
	}
	return 0
}

//export eivroStop
func eivroStop() {
	stopSession()
	debug.FreeOSMemory()
}

//export eivroCancel
func eivroCancel() {
	sessionMu.Lock()
	cancel := cancelLife
	sessionMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// The Android network may be per-app, so test through the actual dispatcher.
//
//export eivroProbe
func eivroProbe() C.int {
	sessionMu.Lock()
	instance := session
	parent := lifetime
	sessionMu.Unlock()
	if instance == nil {
		return 0
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dst, err := xnet.ParseDestination("tcp:" + addr)
			if err != nil {
				return nil, err
			}
			return core.Dial(xsession.SetForcedOutboundTagToContext(ctx, "proxy"), instance, dst)
		},
	}
	defer transport.CloseIdleConnections()
	// Only a bounded numeric category crosses JNI. Raw errors can include
	// endpoints, request paths or credentials.
	var lastFailure C.int
	for _, url := range []string{"https://example.com/", "https://www.gstatic.com/generate_204", "https://1.1.1.1/cdn-cgi/trace"} {
		if parent.Err() != nil {
			return 0
		}
		ctx, cancel := context.WithTimeout(parent, 4*time.Second)
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err == nil {
			resp, err := transport.RoundTrip(req)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == 200 || resp.StatusCode == 204 {
					cancel()
					if req.URL.Hostname() == "1.1.1.1" {
						return 2
					}
					return 1
				}
				lastFailure = -C.int(resp.StatusCode)
			} else {
				var cert *tls.CertificateVerificationError
				var netErr net.Error
				switch {
				case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
					lastFailure = -1
				case errors.As(err, &cert):
					lastFailure = -2
				case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.ErrClosedPipe):
					lastFailure = -3
				case errors.Is(err, syscall.ECONNREFUSED):
					lastFailure = -4
				default:
					lastFailure = 0
				}
			}
		}
		cancel()
	}
	return lastFailure
}
