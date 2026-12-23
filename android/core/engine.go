// The Android app supplies the TUN descriptor; Xray owns only its duplicate.
package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"sync"
	"syscall"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/json"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/dns"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/proxy/shadowsocks"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/tun"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/transport/internet"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)

var (
	sessionMu     sync.Mutex
	session       *core.Instance
	lifetime      context.Context
	cancelLife    context.CancelFunc
	registerOnce  sync.Once
	registerError error
)

func protectSocket(_, _ string, conn syscall.RawConn) error {
	protected := false
	if err := conn.Control(func(fd uintptr) { protected = protect(int(fd)) }); err != nil {
		return err
	}
	if !protected {
		return errors.New("VPN socket protection failed")
	}
	return nil
}

func startSession(config []byte, fd int) error {
	sessionMu.Lock()
	defer sessionMu.Unlock()
	if session != nil || fd < 0 {
		return errors.New("session or descriptor is invalid")
	}
	registerOnce.Do(func() {
		registerError = internet.RegisterDialerController(protectSocket)
	})
	if registerError != nil {
		return registerError
	}
	cfg, err := core.LoadConfig("json", bytes.NewReader(config))
	if err != nil {
		return err
	}
	if err := os.Setenv("XRAY_TUN_FD", strconv.Itoa(fd)); err != nil {
		return err
	}
	defer os.Unsetenv("XRAY_TUN_FD")
	instance, err := core.New(cfg)
	if err != nil {
		return err
	}
	if err := instance.Start(); err != nil {
		instance.Close()
		return err
	}
	session = instance
	lifetime, cancelLife = context.WithCancel(context.Background())
	return nil
}

func stopSession() {
	sessionMu.Lock()
	defer sessionMu.Unlock()
	if session != nil {
		cancelLife()
		session.Close()
		session = nil
		lifetime, cancelLife = nil, nil
	}
}
func main() {}
