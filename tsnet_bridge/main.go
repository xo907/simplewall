package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

var (
	srvMu         sync.Mutex
	srv           *tsnet.Server
	lc            *local.Client
	backendState  = "Starting"
	authURL       = ""
	exitNodeHasV6 = true
	urlRegexp     = regexp.MustCompile(`https://login\.tailscale\.com/[^\s"'<>]+`)
	tokenHex      string
	tokenRaw      []byte
	tcpBufPool    = sync.Pool{
		New: func() any {
			b := make([]byte, 256*1024)
			return &b
		},
	}
)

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

func checkAuth(r *http.Request) bool {
	got := r.Header.Get("X-Token")
	return subtle.ConstantTimeCompare([]byte(got), []byte(tokenHex)) == 1
}

func startControlHTTP() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/state", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		srvMu.Lock()
		client := lc
		stStr := backendState
		srvMu.Unlock()

		if client != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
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
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(stStr))
	})

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		srvMu.Lock()
		client := lc
		curState := backendState
		curURL := authURL
		srvMu.Unlock()

		if client == nil {
			http.Error(w, "not started", http.StatusServiceUnavailable)
			return
		}
		if curState == "Running" {
			_, _ = w.Write([]byte("RUNNING"))
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		if st, err := client.StatusWithoutPeers(ctx); err == nil && st != nil {
			if st.BackendState == "Running" {
				cancel()
				_, _ = w.Write([]byte("RUNNING"))
				return
			}
			if st.AuthURL != "" {
				curURL = st.AuthURL
			}
		}
		if curURL == "" {
			_ = client.StartLoginInteractive(ctx)
		}
		cancel()

		deadline := time.Now().Add(12 * time.Second)
		for time.Now().Before(deadline) {
			srvMu.Lock()
			u := authURL
			stStr := backendState
			srvMu.Unlock()

			if stStr == "Running" {
				_, _ = w.Write([]byte("RUNNING"))
				return
			}
			if u != "" {
				_, _ = w.Write([]byte("URL:" + u))
				return
			}

			qctx, qcancel := context.WithTimeout(r.Context(), 1000*time.Millisecond)
			if st, err := client.StatusWithoutPeers(qctx); err == nil && st != nil {
				if st.BackendState == "Running" {
					qcancel()
					_, _ = w.Write([]byte("RUNNING"))
					return
				}
				if st.AuthURL != "" {
					qcancel()
					_, _ = w.Write([]byte("URL:" + st.AuthURL))
					return
				}
			}
			qcancel()
			time.Sleep(150 * time.Millisecond)
		}
		http.Error(w, "timeout waiting for auth URL", http.StatusGatewayTimeout)
	})

	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		srvMu.Lock()
		client := lc
		srvMu.Unlock()
		if client == nil {
			http.Error(w, "not started", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		err := client.Logout(ctx)
		cancel()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		srvMu.Lock()
		authURL = ""
		backendState = "NeedsLogin"
		srvMu.Unlock()
		_, _ = w.Write([]byte("OK"))
	})

	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		srvMu.Lock()
		client := lc
		srvMu.Unlock()
		if client == nil {
			http.Error(w, "not started", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if st, err := client.Status(ctx); err == nil && st != nil {
			for _, peer := range st.Peer {
				if peer != nil && peer.ExitNode {
					hasV6 := false
					if peer.AllowedIPs != nil {
						for i := 0; i < peer.AllowedIPs.Len(); i++ {
							p := peer.AllowedIPs.At(i)
							if p.Bits() == 0 && p.Addr().Is6() {
								hasV6 = true
								break
							}
						}
					}
					if !hasV6 && peer.PrimaryRoutes != nil {
						for i := 0; i < peer.PrimaryRoutes.Len(); i++ {
							p := peer.PrimaryRoutes.At(i)
							if p.Bits() == 0 && p.Addr().Is6() {
								hasV6 = true
								break
							}
						}
					}
					srvMu.Lock()
					exitNodeHasV6 = hasV6
					srvMu.Unlock()
					break
				}
			}
			data, err := json.Marshal(st)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(data)
			return
		}
		http.Error(w, "status failed", http.StatusInternalServerError)
	})

	mux.HandleFunc("/exit-node", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		srvMu.Lock()
		client := lc
		srvMu.Unlock()
		if client == nil {
			http.Error(w, "not started", http.StatusServiceUnavailable)
			return
		}

		target := strings.TrimSpace(r.URL.Query().Get("ip"))
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()

		if target == "" {
			mp := &ipn.MaskedPrefs{
				Prefs:         ipn.Prefs{ExitNodeID: "", ExitNodeIP: netip.Addr{}},
				ExitNodeIDSet: true,
				ExitNodeIPSet: true,
			}
			if _, err := client.EditPrefs(ctx, mp); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte("OK"))
			return
		}

		var matchedID tailcfg.StableNodeID
		hasV6 := true
		if st, err := client.Status(ctx); err == nil && st != nil {
			for _, peer := range st.Peer {
				if peer == nil || !peer.ExitNodeOption {
					continue
				}
				for _, ip := range peer.TailscaleIPs {
					if ip.String() == target {
						matchedID = peer.ID
						// Check whether this exit node advertises IPv6 default route (::/0)
						hasV6 = false
						if peer.AllowedIPs != nil {
							for i := 0; i < peer.AllowedIPs.Len(); i++ {
								p := peer.AllowedIPs.At(i)
								if p.Bits() == 0 && p.Addr().Is6() {
									hasV6 = true
									break
								}
							}
						}
						if !hasV6 && peer.PrimaryRoutes != nil {
							for i := 0; i < peer.PrimaryRoutes.Len(); i++ {
								p := peer.PrimaryRoutes.At(i)
								if p.Bits() == 0 && p.Addr().Is6() {
									hasV6 = true
									break
								}
							}
						}
						break
					}
				}
				if matchedID != "" {
					break
				}
			}
		}

		srvMu.Lock()
		exitNodeHasV6 = hasV6
		srvMu.Unlock()

		var mp *ipn.MaskedPrefs
		if matchedID != "" {
			mp = &ipn.MaskedPrefs{
				Prefs:         ipn.Prefs{ExitNodeID: matchedID, ExitNodeIP: netip.Addr{}},
				ExitNodeIDSet: true,
				ExitNodeIPSet: true,
			}
		} else {
			addr, err := netip.ParseAddr(target)
			if err != nil {
				http.Error(w, "invalid ip", http.StatusBadRequest)
				return
			}
			mp = &ipn.MaskedPrefs{
				Prefs:         ipn.Prefs{ExitNodeID: "", ExitNodeIP: addr},
				ExitNodeIDSet: true,
				ExitNodeIPSet: true,
			}
		}

		if _, err := client.EditPrefs(ctx, mp); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("OK"))
	})

	go func() {
		_ = http.Serve(ln, mux)
	}()

	return ln.Addr().(*net.TCPAddr).Port, nil
}

// Binary TCP relay protocol:
// Client -> Bridge: [16B tokenRaw][1B af (4|6)][16B dstIP][2B dstPort BE] (35 bytes)
// Bridge -> Client: [1B status (0=OK, 1=FAIL)] followed by raw bidirectional TCP stream
func handleTCPRelayConn(c net.Conn) {
	defer c.Close()

	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(1 << 20)
		_ = tc.SetWriteBuffer(1 << 20)
	}

	var hdr [35]byte
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	if subtle.ConstantTimeCompare(hdr[:16], tokenRaw) != 1 {
		return
	}

	af := hdr[16]
	var dstIP net.IP
	if af == 4 {
		dstIP = net.IP(hdr[17:21])
	} else if af == 6 {
		dstIP = net.IP(hdr[17:33])
	} else {
		_, _ = c.Write([]byte{1})
		return
	}
	dstPort := binary.BigEndian.Uint16(hdr[33:35])

	srvMu.Lock()
	s := srv
	v6OK := exitNodeHasV6
	srvMu.Unlock()
	if s == nil || (af == 6 && !v6OK) {
		// Fail fast on IPv6 when exit node doesn't route ::/0 so browser Happy Eyeballs switches to IPv4 in <1ms
		_, _ = c.Write([]byte{1})
		return
	}

	dst := net.JoinHostPort(dstIP.String(), strconv.Itoa(int(dstPort)))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	up, err := s.Dial(ctx, "tcp", dst)
	cancel()
	if err != nil {
		_, _ = c.Write([]byte{1})
		return
	}
	defer up.Close()

	if _, err := c.Write([]byte{0}); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		bp := tcpBufPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(up, c, *bp)
		tcpBufPool.Put(bp)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		bp := tcpBufPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(c, up, *bp)
		tcpBufPool.Put(bp)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()

	<-done
	<-done
}

func startTCPRelay() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleTCPRelayConn(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// Binary UDP relay protocol:
// Client -> Bridge: [16B tokenRaw][4B flowID LE][1B af (4|6)][16B dstIP][2B dstPort BE][payload] (39+ bytes)
// Bridge -> Client: [4B flowID LE][1B af (4|6)][16B dstIP][2B dstPort BE][reply_payload] (23+ bytes)
type udpFlow struct {
	flowID     uint32
	af         byte
	origDstIP  [16]byte
	origDstP   uint16
	idleLimit  int64
	txCh       chan []byte
	closeOnce  sync.Once
	closedCh   chan struct{}
	clientAddr *net.UDPAddr
	lastSeen   int64
}

func (f *udpFlow) stop() {
	f.closeOnce.Do(func() {
		close(f.closedCh)
	})
}

func startUDPRelay() (int, error) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, err
	}
	_ = pc.SetReadBuffer(4 << 20)
	_ = pc.SetWriteBuffer(4 << 20)

	var mu sync.Mutex
	flows := make(map[uint32]*udpFlow)

	// Idle flow reaper
	go func() {
		for {
			time.Sleep(10 * time.Second)
			now := time.Now().Unix()
			mu.Lock()
			for id, f := range flows {
				if now-f.lastSeen > f.idleLimit {
					f.stop()
					delete(flows, id)
				}
			}
			mu.Unlock()
		}
	}()

	go func() {
		buf := make([]byte, 65535)
		for {
			n, caddr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 39 {
				continue
			}
			if subtle.ConstantTimeCompare(buf[:16], tokenRaw) != 1 {
				continue
			}
			flowID := binary.LittleEndian.Uint32(buf[16:20])
			af := buf[20]
			var origDst [16]byte
			copy(origDst[:], buf[21:37])
			dstPort := binary.BigEndian.Uint16(buf[37:39])

			payload := make([]byte, n-39)
			copy(payload, buf[39:n])

			mu.Lock()
			f := flows[flowID]
			if f != nil {
				f.lastSeen = time.Now().Unix()
				f.clientAddr = caddr
			}
			mu.Unlock()

			if f == nil {
				var dialIP net.IP
				if af == 4 {
					dialIP = net.IP(origDst[:4])
				} else if af == 6 {
					dialIP = net.IP(origDst[:16])
				} else {
					continue
				}
				// Redirect private LAN DNS to 1.1.1.1 through exit node so zero DNS leaks occur
				if dstPort == 53 && (dialIP.IsPrivate() || dialIP.IsLinkLocalUnicast() || dialIP.IsLoopback()) {
					if af == 4 {
						dialIP = net.IPv4(1, 1, 1, 1)
					} else {
						dialIP = net.ParseIP("2606:4700:4700::1111")
					}
				}

				srvMu.Lock()
				s := srv
				v6OK := exitNodeHasV6
				srvMu.Unlock()
				if s == nil || (af == 6 && !v6OK) {
					continue
				}

				dst := net.JoinHostPort(dialIP.String(), strconv.Itoa(int(dstPort)))
				idleLim := int64(60)
				if dstPort == 53 {
					idleLim = 15
				}

				nf := &udpFlow{
					flowID:     flowID,
					af:         af,
					origDstIP:  origDst,
					origDstP:   dstPort,
					idleLimit:  idleLim,
					txCh:       make(chan []byte, 64),
					closedCh:   make(chan struct{}),
					clientAddr: caddr,
					lastSeen:   time.Now().Unix(),
				}

				mu.Lock()
				if old := flows[flowID]; old != nil {
					old.stop()
				}
				flows[flowID] = nf
				mu.Unlock()
				f = nf

				// Dial & pump asynchronously so new UDP/DNS/QUIC flows NEVER block the UDP relay loop!
				go func(fl *udpFlow, dialDst string, ts *tsnet.Server) {
					defer func() {
						mu.Lock()
						if flows[fl.flowID] == fl {
							delete(flows, fl.flowID)
						}
						mu.Unlock()
						fl.stop()
					}()

					ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
					uconn, err := ts.Dial(ctx, "udp", dialDst)
					cancel()
					if err != nil {
						return
					}
					defer uconn.Close()

					// Reader goroutine: exit node -> simplewall
					go func() {
						rbuf := make([]byte, 65535)
						for {
							_ = uconn.SetReadDeadline(time.Now().Add(time.Duration(fl.idleLimit+5) * time.Second))
							rn, err := uconn.Read(rbuf[23:])
							if err != nil {
								var ne net.Error
								if errors.As(err, &ne) && ne.Timeout() {
									mu.Lock()
									idle := time.Now().Unix() - fl.lastSeen
									mu.Unlock()
									if idle <= fl.idleLimit {
										continue
									}
								}
								fl.stop()
								return
							}
							if rn <= 0 {
								continue
							}
							binary.LittleEndian.PutUint32(rbuf[0:4], fl.flowID)
							rbuf[4] = fl.af
							copy(rbuf[5:21], fl.origDstIP[:])
							binary.BigEndian.PutUint16(rbuf[21:23], fl.origDstP)

							mu.Lock()
							fl.lastSeen = time.Now().Unix()
							destClient := fl.clientAddr
							mu.Unlock()

							_, _ = pc.WriteToUDP(rbuf[:23+rn], destClient)
						}
					}()

					// Writer loop: simplewall -> exit node
					for {
						select {
						case <-fl.closedCh:
							return
						case p := <-fl.txCh:
							if _, err := uconn.Write(p); err != nil {
								return
							}
						}
					}
				}(nf, dst, s)
			}

			select {
			case f.txCh <- payload:
			default:
			}
		}
	}()

	return pc.LocalAddr().(*net.UDPAddr).Port, nil
}

func main() {
	dirFlag := flag.String("dir", "", "tsnet state directory")
	hostFlag := flag.String("host", "simplewall", "tsnet hostname")
	tokFlag := flag.String("token", "", "32-char hex auth token")
	flag.Parse()

	tokenHex = strings.TrimSpace(*tokFlag)
	var err error
	tokenRaw, err = hex.DecodeString(tokenHex)
	if err != nil || len(tokenRaw) != 16 {
		os.Exit(2)
	}

	if *dirFlag != "" {
		_ = os.MkdirAll(*dirFlag, 0700)
	}

	s := &tsnet.Server{
		Hostname: *hostFlag,
		Dir:      *dirFlag,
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
		os.Exit(3)
	}
	client, err := s.LocalClient()
	if err != nil {
		_ = s.Close()
		os.Exit(4)
	}

	srvMu.Lock()
	srv = s
	lc = client
	srvMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchBus(ctx, client)

	ctrlPort, err := startControlHTTP()
	if err != nil {
		os.Exit(5)
	}
	tcpPort, err := startTCPRelay()
	if err != nil {
		os.Exit(6)
	}
	udpPort, err := startUDPRelay()
	if err != nil {
		os.Exit(7)
	}

	// Signal ready ports to parent simplewall.exe
	fmt.Printf("{\"ctrl\":%d,\"tcp\":%d,\"udp\":%d}\n", ctrlPort, tcpPort, udpPort)
	_ = os.Stdout.Sync()

	// Stay alive until parent closes stdin or terminates via Job Object
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = s.Close()
}
