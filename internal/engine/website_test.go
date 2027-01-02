package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/guanzihao166/Minging_Net_v2_agent/internal/journal"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/meter"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
	M "github.com/sagernet/sing/common/metadata"
)

func TestWebsitePolicyAcrossCores(t *testing.T) {
	for _, proxy := range []string{"vless", "vmess"} {
		t.Run(proxy, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			in := fixtureInbound(t, proxy)
			if proxy == "vmess" {
				in.Config.TLS = false
				in.Config.Security = "none"
			}
			in.Config.Transport = "tcp"
			store, err := journal.Open(t.TempDir(), strings.Repeat("a", 256))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			tracker := meter.New(ctx, &fixtureController{}, store)
			defer tracker.Stop()
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("observed domain events: %+v", tracker.WebsiteBatch())
				}
			})
			instance := New(ctx, "", tracker, nil, tracker.Update, tracker.CloseInbound)
			defer instance.Close()
			s := wire.Snapshot{
				ProtocolVersion: 1, ServerID: 1, Revision: strings.Repeat("a", 64),
				IssuedAt: time.Now(), ValidUntil: time.Now().Add(time.Minute), Inbounds: []wire.Inbound{in},
				WebsitePolicy: &wire.WebsitePolicy{Revision: 1, AuditEnabled: true, PageHTML: "<h1>访问受限 · 自定义通知</h1>", Rules: []wire.WebsiteRule{
					{Domain: "blocked.example", Action: "block"},
					{Domain: "notice.example", Subdomains: true, Action: "page"},
				}},
			}
			if err := instance.Apply(s); err != nil {
				t.Fatal(err)
			}
			client := clientBox(t, in)
			dial := func(dest string) net.Conn {
				t.Helper()
				c, err := client.Outbound().Default().DialContext(ctx, "tcp", M.ParseSocksaddr(dest))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				c.SetDeadline(time.Now().Add(4 * time.Second))
				return c
			}
			denied := dial("192.0.2.80:80")
			fmt.Fprint(denied, "GET /private-path HTTP/1.1\r\nHost: blocked.example\r\n\r\n")
			if _, err := denied.Read(make([]byte, 1)); err == nil {
				t.Fatal("blocked target returned bytes")
			} else if n, ok := err.(net.Error); ok && n.Timeout() {
				t.Fatal("blocked stream timed out instead of closing")
			}
			httpConn := dial("192.0.2.80:80")
			fmt.Fprint(httpConn, "GET /private-path HTTP/1.1\r\nHost: sub.notice.example\r\n\r\n")
			verifyWebsiteNotice(t, httpConn)
			tlsConn := tls.Client(dial("192.0.2.81:443"), &tls.Config{ServerName: "notice.example", InsecureSkipVerify: true})
			tlsConn.SetDeadline(time.Now().Add(4 * time.Second))
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				t.Fatal(err)
			}
			if got := tlsConn.ConnectionState().PeerCertificates[0].DNSNames; len(got) != 1 || got[0] != "blocked.invalid" {
				t.Fatalf("unexpected notice certificate name %v", got)
			}
			verifyWebsiteNotice(t, tlsConn)
			batch := tracker.WebsiteBatch()
			if len(batch) != 3 {
				t.Fatalf("expected three domain-only events, got %+v", batch)
			}
			for _, event := range batch {
				if event.UserID != in.Users[0].ID || event.InboundID != in.ID || event.Epoch != in.Users[0].Epoch {
					t.Fatalf("invalid event account mapping %+v", event)
				}
			}
			tracker.AckWebsiteBatch(batch)
			if len(tracker.WebsiteBatch()) != 0 {
				t.Fatal("acknowledged events remained in the queue")
			}
		})
	}
}

func verifyWebsiteNotice(t *testing.T, c net.Conn) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 403 || !strings.Contains(string(body), "访问受限 · 自定义通知") || strings.Contains(string(body), "private-path") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("unexpected fixed notice: %d %s %v", resp.StatusCode, body, err)
	}
}

func TestPolicyChangeRechecksOpenStreams(t *testing.T) {
	for _, proxy := range []string{"vless", "vmess"} {
		t.Run(proxy, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), egressTestKey{}, true), 12*time.Second)
			defer cancel()
			in := fixtureInbound(t, proxy)
			if proxy == "vmess" {
				in.Config.TLS = false
				in.Config.Security = "none"
			}
			in.Config.Transport = "tcp"
			store, err := journal.Open(t.TempDir(), strings.Repeat("a", 256))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			tracker := meter.New(ctx, &fixtureController{}, store)
			defer tracker.Stop()
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("observed domain events: %+v", tracker.WebsiteBatch())
				}
			})
			instance := New(ctx, "", tracker, nil, tracker.Update, tracker.CloseInbound)
			defer instance.Close()
			s := wire.Snapshot{
				ProtocolVersion: 1, ServerID: 1, Revision: strings.Repeat("a", 64),
				IssuedAt: time.Now(), ValidUntil: time.Now().Add(time.Minute), Inbounds: []wire.Inbound{in},
				WebsitePolicy: &wire.WebsitePolicy{Revision: 1, AuditEnabled: true, PageHTML: "<h1>访问受限 · 自定义通知</h1>", Rules: []wire.WebsiteRule{
					{Domain: "blocked.example", Action: "block"},
					{Domain: "notice.example", Subdomains: true, Action: "page"},
				}},
			}
			apply := instance.Apply
			// VMess: use the same loopback-only fixture as the protocol tests.
			// Keep the sniff rule; only omit route rejection for the local echo server.
			if proxy == "vmess" {
				kind, raw, err := plan(in, "", true)
				if err != nil {
					t.Fatal(err)
				}
				var config map[string]any
				if err := json.Unmarshal(raw, &config); err != nil {
					t.Fatal(err)
				}
				route := config["route"].(map[string]any)
				rules := []any{}
				for _, r := range route["rules"].([]any) {
					if r.(map[string]any)["action"] == "sniff" {
						rules = append(rules, r)
					}
				}
				route["rules"] = rules
				raw, err = json.Marshal(config)
				if err != nil {
					t.Fatal(err)
				}
				core, err := instance.start(kind, raw)
				if err != nil {
					t.Fatal(err)
				}
				defer core.Close()
				if err := core.Start(); err != nil {
					t.Fatal(err)
				}
				apply = func(s wire.Snapshot) error { tracker.Update(s); return nil }
			}
			if err := apply(s); err != nil {
				t.Fatal(err)
			}
			client := clientBox(t, in)
			dial := func(dest string) net.Conn {
				t.Helper()
				c, err := client.Outbound().Default().DialContext(ctx, "tcp", M.ParseSocksaddr(dest))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				c.SetDeadline(time.Now().Add(4 * time.Second))
				return c
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					c, e := ln.Accept()
					if e != nil {
						return
					}
					go func(c net.Conn) { defer c.Close(); io.Copy(c, c) }(c)
				}
			}()
			dest := ln.Addr().String()
			send := func(c net.Conn, host string) error {
				c.SetDeadline(time.Now().Add(2 * time.Second))
				msg := "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: keep-alive\r\n\r\n"
				if _, e := io.WriteString(c, msg); e != nil {
					return e
				}
				buf := make([]byte, len(msg))
				if _, e := io.ReadFull(c, buf); e != nil {
					return e
				}
				if string(buf) != msg {
					return fmt.Errorf("unexpected reply")
				}
				return nil
			}
			old, other := dial(dest), dial(dest)
			if err := send(old, "api.x.com"); err != nil {
				t.Fatal("baseline", err)
			}
			if err := send(other, "notx.com"); err != nil {
				t.Fatal("control", err)
			}
			s.IssuedAt = time.Now()
			s.Revision = strings.Repeat("b", 64)
			s.WebsitePolicy = &wire.WebsitePolicy{Revision: 2, AuditEnabled: true, Rules: []wire.WebsiteRule{{Domain: "x.com", Subdomains: true, Action: "block"}}}
			if err := apply(s); err != nil {
				t.Fatal(err)
			}
			for _, c := range []net.Conn{old, dial(dest)} {
				err := send(c, "api.x.com")
				if err == nil {
					t.Fatal("blocked stream returned bytes")
				}
				if e, ok := err.(net.Error); ok && e.Timeout() {
					t.Fatal("blocked stream timed out instead of closing")
				}
			}
			if err := send(other, "notx.com"); err != nil {
				t.Fatal("unrelated connection closed", err)
			}
		})
	}
}
