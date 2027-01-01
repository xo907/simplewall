package main

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

var (
	srvMu        sync.Mutex
	srv          *tsnet.Server
	lc           *local.Client
	watchCancel  context.CancelFunc
	backendState = "Stopped"
	authURL      = ""
	lastErr      = ""

	tcpMu     sync.Mutex
	tcpConns  = make(map[int64]net.Conn)
	udpMu     sync.Mutex
	udpConns  = make(map[int64]net.Conn)
	nextID    atomic.Int64
	urlRegexp = regexp.MustCompile(`https://login\.tailscale\.com/[^\s"'<>]+`)
)

func copyCString(dst *C.char, capLen C.int, s string) C.int {
	if dst == nil || capLen <= 0 {
		return 0
	}
	maxLen := int(capLen) - 1
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	out := unsafe.Slice((*byte)(unsafe.Pointer(dst)), int(capLen))
	copy(out, s)
	out[len(s)] = 0
	return C.int(len(s))
}

func watchBus(ctx context.Context, client *local.Client) {
	for ctx.Err() == nil {
		watcher, err := client.WatchIPNBus(ctx, ipn.NotifyInitialState)
		if err != nil {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		for {
			n, err := watcher.Next()
			if err != nil {
				watcher.Close()
				break
			}
			srvMu.Lock()
			if n.State != nil {
				backendState = n.State.String()
				if *n.State == ipn.Running {
					authURL = ""
				}
			}
			if n.BrowseToURL != nil && *n.BrowseToURL != "" {
				authURL = *n.BrowseToURL
			}
			srvMu.Unlock()
		}
		time.Sleep(500 * time.Millisecond)
	}
}

//export tsnet_start
func tsnet_start(cStateDir *C.char, cHostname *C.char) C.int {
	stateDir := ""
	hostname := "simplewall"
	if cStateDir != nil {
		stateDir = C.GoString(cStateDir)
	}
	if cHostname != nil {
		h := strings.TrimSpace(C.GoString(cHostname))
		if h != "" {
			hostname = h
		}
	}

	srvMu.Lock()
	if srv != nil {
		srvMu.Unlock()
		return 1
	}

	if stateDir != "" {
		_ = os.MkdirAll(stateDir, 0700)
	}

	s := &tsnet.Server{
		Hostname: hostname,
		Dir:      stateDir,
		Logf:     func(format string, args ...any) {},
		UserLogf: func(format string, args ...any) {
			msg := strings.TrimSpace(format)
			if m := urlRegexp.FindString(msg); m != "" {
				srvMu.Lock()
				authURL = m
				srvMu.Unlock()
			}
			for _, a := range args {
				if str, ok := a.(string); ok {
					if m := urlRegexp.FindString(str); m != "" {
						srvMu.Lock()
						authURL = m
						srvMu.Unlock()
					}
				}
			}
		},
	}

	if err := s.Start(); err != nil {
		lastErr = err.Error()
		srvMu.Unlock()
		return 0
	}

	client, err := s.LocalClient()
	if err != nil {
		lastErr = err.Error()
		_ = s.Close()
		srvMu.Unlock()
		return 0
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv = s
	lc = client
	watchCancel = cancel
	backendState = "Starting"
	authURL = ""
	lastErr = ""
	srvMu.Unlock()

	go watchBus(ctx, client)
	return 1
}

//export tsnet_stop
func tsnet_stop() {
	srvMu.Lock()
	cancel := watchCancel
	s := srv
	watchCancel = nil
	srv = nil
	lc = nil
	backendState = "Stopped"
	authURL = ""
	srvMu.Unlock()

	if cancel != nil {
		cancel()
	}

	tcpMu.Lock()
	for id, c := range tcpConns {
		_ = c.Close()
		delete(tcpConns, id)
	}
	tcpMu.Unlock()

	udpMu.Lock()
	for id, c := range udpConns {
		_ = c.Close()
		delete(udpConns, id)
	}
	udpMu.Unlock()

	if s != nil {
		_ = s.Close()
	}
}

//export tsnet_get_state
func tsnet_get_state(outState *C.char, capLen C.int) C.int {
	srvMu.Lock()
	client := lc
	stStr := backendState
	srvMu.Unlock()

	if client != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		st, err := client.StatusWithoutPeers(ctx)
		cancel()
		if err == nil && st != nil && st.BackendState != "" {
			stStr = st.BackendState
			srvMu.Lock()
			backendState = stStr
			if st.AuthURL != "" {
				authURL = st.AuthURL
			}
			srvMu.Unlock()
		}
	}

	copyCString(outState, capLen, stStr)
	if stStr == "Running" {
		return 1
	}
	return 0
}

//export tsnet_start_login
func tsnet_start_login(outURL *C.char, urlCap C.int, waitMs C.int) C.int {
	srvMu.Lock()
	client := lc
	curState := backendState
	curURL := authURL
	srvMu.Unlock()

	if client == nil {
		return 0
	}
	if curState == "Running" {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if st, err := client.StatusWithoutPeers(ctx); err == nil && st != nil {
		if st.BackendState == "Running" {
			cancel()
			return 2
		}
		if st.AuthURL != "" {
			curURL = st.AuthURL
		}
	}
	if curURL == "" {
		_ = client.StartLoginInteractive(ctx)
	}
	cancel()

	if waitMs <= 0 {
		waitMs = 8000
	}
	deadline := time.Now().Add(time.Duration(waitMs) * time.Millisecond)

	for time.Now().Before(deadline) {
		srvMu.Lock()
		u := authURL
		stStr := backendState
		srvMu.Unlock()

		if stStr == "Running" {
			return 2
		}
		if u != "" {
			copyCString(outURL, urlCap, u)
			return 1
		}

		qctx, qcancel := context.WithTimeout(context.Background(), 1000*time.Millisecond)
		if st, err := client.StatusWithoutPeers(qctx); err == nil && st != nil {
			if st.BackendState == "Running" {
				qcancel()
				return 2
			}
			if st.AuthURL != "" {
				qcancel()
				copyCString(outURL, urlCap, st.AuthURL)
				return 1
			}
		}
		qcancel()
		time.Sleep(150 * time.Millisecond)
	}
	return 0
}

//export tsnet_logout
func tsnet_logout() C.int {
	srvMu.Lock()
	client := lc
	srvMu.Unlock()

	if client == nil {
		return 0
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	err := client.Logout(ctx)
	cancel()
	if err != nil {
		return 0
	}

	srvMu.Lock()
	authURL = ""
	backendState = "NeedsLogin"
	srvMu.Unlock()
	return 1
}

//export tsnet_get_status_json
func tsnet_get_status_json(outBuf *C.char, capLen C.int) C.int {
	srvMu.Lock()
	client := lc
	srvMu.Unlock()

	if client == nil || outBuf == nil || capLen <= 1 {
		return -1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	st, err := client.Status(ctx)
	cancel()
	if err != nil || st == nil {
		return -1
	}

	data, err := json.Marshal(st)
	if err != nil {
		return -1
	}
	if len(data) >= int(capLen) {
		return -1
	}

	out := unsafe.Slice((*byte)(unsafe.Pointer(outBuf)), int(capLen))
	copy(out, data)
	out[len(data)] = 0
	return C.int(len(data))
}

//export tsnet_set_exit_node
func tsnet_set_exit_node(cIP *C.char) C.int {
	srvMu.Lock()
	client := lc
	srvMu.Unlock()

	if client == nil {
		return 0
	}

	target := ""
	if cIP != nil {
		target = strings.TrimSpace(C.GoString(cIP))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	if target == "" {
		mp := &ipn.MaskedPrefs{
			Prefs: ipn.Prefs{
				ExitNodeID: "",
				ExitNodeIP: netip.Addr{},
			},
			ExitNodeIDSet: true,
			ExitNodeIPSet: true,
		}
		_, err := client.EditPrefs(ctx, mp)
		if err != nil {
			return 0
		}
		return 1
	}

	var matchedID tailcfg.StableNodeID
	if st, err := client.Status(ctx); err == nil && st != nil {
		for _, peer := range st.Peer {
			if peer == nil || !peer.ExitNodeOption {
				continue
			}
			for _, ip := range peer.TailscaleIPs {
				if ip.String() == target {
					matchedID = peer.ID
					break
				}
			}
			if matchedID != "" {
				break
			}
		}
	}

	if matchedID != "" {
		mp := &ipn.MaskedPrefs{
			Prefs: ipn.Prefs{
				ExitNodeID: matchedID,
				ExitNodeIP: netip.Addr{},
			},
			ExitNodeIDSet: true,
			ExitNodeIPSet: true,
		}
		_, err := client.EditPrefs(ctx, mp)
		if err != nil {
			return 0
		}
		return 1
	}

	addr, err := netip.ParseAddr(target)
	if err != nil {
		return 0
	}
	mp := &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			ExitNodeID: "",
			ExitNodeIP: addr,
		},
		ExitNodeIDSet: true,
		ExitNodeIPSet: true,
	}
	_, err = client.EditPrefs(ctx, mp)
	if err != nil {
		return 0
	}
	return 1
}

//export tsnet_tcp_dial
func tsnet_tcp_dial(cDstIP *C.char, dstPort C.uint16_t, timeoutMs C.int) C.int64_t {
	srvMu.Lock()
	s := srv
	srvMu.Unlock()

	if s == nil || cDstIP == nil {
		return 0
	}
	if timeoutMs <= 0 {
		timeoutMs = 15000
	}

	dst := net.JoinHostPort(C.GoString(cDstIP), strconv.Itoa(int(dstPort)))
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	conn, err := s.Dial(ctx, "tcp", dst)
	cancel()
	if err != nil {
		return 0
	}

	id := nextID.Add(1)
	tcpMu.Lock()
	tcpConns[id] = conn
	tcpMu.Unlock()
	return C.int64_t(id)
}

//export tsnet_tcp_read
func tsnet_tcp_read(connID C.int64_t, buf unsafe.Pointer, bufLen C.int) C.int {
	if buf == nil || bufLen <= 0 {
		return -1
	}
	tcpMu.Lock()
	conn := tcpConns[int64(connID)]
	tcpMu.Unlock()
	if conn == nil {
		return -1
	}

	dst := unsafe.Slice((*byte)(buf), int(bufLen))
	n, err := conn.Read(dst)
	if n > 0 {
		return C.int(n)
	}
	if err != nil {
		return 0
	}
	return 0
}

//export tsnet_tcp_write
func tsnet_tcp_write(connID C.int64_t, buf unsafe.Pointer, bufLen C.int) C.int {
	if buf == nil || bufLen <= 0 {
		return -1
	}
	tcpMu.Lock()
	conn := tcpConns[int64(connID)]
	tcpMu.Unlock()
	if conn == nil {
		return -1
	}

	src := unsafe.Slice((*byte)(buf), int(bufLen))
	total := 0
	for total < len(src) {
		n, err := conn.Write(src[total:])
		if n > 0 {
			total += n
		}
		if err != nil {
			return -1
		}
	}
	return C.int(total)
}

//export tsnet_tcp_close
func tsnet_tcp_close(connID C.int64_t) {
	tcpMu.Lock()
	conn := tcpConns[int64(connID)]
	delete(tcpConns, int64(connID))
	tcpMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

//export tsnet_udp_dial
func tsnet_udp_dial(cDstIP *C.char, dstPort C.uint16_t, timeoutMs C.int) C.int64_t {
	srvMu.Lock()
	s := srv
	srvMu.Unlock()

	if s == nil || cDstIP == nil {
		return 0
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}

	dst := net.JoinHostPort(C.GoString(cDstIP), strconv.Itoa(int(dstPort)))
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	conn, err := s.Dial(ctx, "udp", dst)
	cancel()
	if err != nil {
		return 0
	}

	id := nextID.Add(1)
	udpMu.Lock()
	udpConns[id] = conn
	udpMu.Unlock()
	return C.int64_t(id)
}

//export tsnet_udp_write
func tsnet_udp_write(udpID C.int64_t, buf unsafe.Pointer, bufLen C.int) C.int {
	if buf == nil || bufLen < 0 {
		return -1
	}
	udpMu.Lock()
	conn := udpConns[int64(udpID)]
	udpMu.Unlock()
	if conn == nil {
		return -1
	}

	src := unsafe.Slice((*byte)(buf), int(bufLen))
	n, err := conn.Write(src)
	if err != nil {
		return -1
	}
	return C.int(n)
}

//export tsnet_udp_read
func tsnet_udp_read(udpID C.int64_t, buf unsafe.Pointer, bufCap C.int, timeoutMs C.int) C.int {
	if buf == nil || bufCap <= 0 {
		return -1
	}
	udpMu.Lock()
	conn := udpConns[int64(udpID)]
	udpMu.Unlock()
	if conn == nil {
		return -1
	}

	if timeoutMs <= 0 {
		timeoutMs = 500
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(timeoutMs) * time.Millisecond))

	dst := unsafe.Slice((*byte)(buf), int(bufCap))
	n, err := conn.Read(dst)
	if n > 0 {
		return C.int(n)
	}
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return 0
		}
		return -1
	}
	return 0
}

//export tsnet_udp_close
func tsnet_udp_close(udpID C.int64_t) {
	udpMu.Lock()
	conn := udpConns[int64(udpID)]
	delete(udpConns, int64(udpID))
	udpMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func main() {}
