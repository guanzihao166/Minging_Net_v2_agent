package media

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

type Report struct {
	CheckedAt time.Time `json:"checked_at"`
	Results   []Result  `json:"results"`
}

type uploader interface {
	Do(context.Context, string, string, any, any) error
}

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) &&
		!netip.MustParsePrefix("198.18.0.0/15").Contains(ip)
}

func destination(u *url.URL) bool {
	return u.Scheme == "https" && u.User == nil && u.Port() == "" && u.Hostname() != ""
}

func clientFor(family int) *http.Client {
	dialer := net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		Proxy: nil, MaxIdleConns: 8, MaxConnsPerHost: 2, IdleConnTimeout: 8 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(ctx context.Context, _ string, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || port != "443" {
				return nil, errors.New("invalid endpoint")
			}
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, fmt.Sprintf("ip%d", family), host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range addrs {
				if !public(ip) {
					continue
				}
				conn, err := dialer.DialContext(ctx, fmt.Sprintf("tcp%d", family), net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
				if ctx.Err() != nil {
					break
				}
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, &net.DNSError{Err: "no public address", IsNotFound: true}
		},
	}
	return &http.Client{Transport: tr, Timeout: 8 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || !destination(req.URL) {
			return http.ErrUseLastResponse
		}
		old, e := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(via[0].URL.Hostname()))
		next, e2 := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(req.URL.Hostname()))
		if e != nil || e2 != nil || old != next {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

func families() []int {
	list := []int{4}
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Addr().Is6() && public(prefix.Addr()) {
			return append(list, 6)
		}
	}
	return list
}

func collect(ctx context.Context, versions []int, makeClient func(int) *http.Client) Report {
	results := make([]Result, len(checks)*len(versions))
	// One family at a time. A slow platform cannot stall metering or config sync.
	for batch, family := range versions {
		client := makeClient(family)
		var workers sync.WaitGroup
		jobs := make(chan int, len(checks))
		for i := range checks {
			jobs <- i
		}
		close(jobs)
		for range 6 {
			workers.Add(1)
			go func() {
				defer workers.Done()
				for i := range jobs {
					if ctx.Err() != nil {
						return
					}
					results[batch*len(checks)+i] = probe(ctx, client, checks[i], family)
				}
			}()
		}
		workers.Wait()
		client.CloseIdleConnections()
	}
	return Report{CheckedAt: time.Now().UTC().Truncate(time.Second), Results: results}
}

func pause(ctx context.Context, delta time.Duration) bool {
	timer := time.NewTimer(delta)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func save(file string, r Report) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err = os.WriteFile(file+".tmp", raw, 0600); err != nil {
		return err
	}
	return os.Rename(file+".tmp", file)
}

// Run is intentionally not exposed by the management listener. A restart
// replays the fresh snapshot instead of running another full set of checks.
func Run(ctx context.Context, up uploader, stateDir string, serverID int64, ready func() bool) {
	file := filepath.Join(stateDir, fmt.Sprintf("media-v4-%d.json", serverID))
	var report Report
	if data, err := os.ReadFile(file); err == nil {
		if json.Unmarshal(data, &report) != nil || report.CheckedAt.After(time.Now()) || len(report.Results) < len(checks) {
			report = Report{}
		}
	}
	next := report.CheckedAt.Add(time.Hour)
	for ctx.Err() == nil {
		if !ready() {
			if !pause(ctx, time.Minute) {
				return
			}
			continue
		}
		if !time.Now().Before(next) {
			next = time.Now().Add(time.Hour)
			job, cancel := context.WithTimeout(ctx, 10*time.Minute)
			report = collect(job, families(), clientFor)
			err := job.Err()
			cancel()
			if err != nil {
				report = Report{}
				if !pause(ctx, time.Until(next)) {
					return
				}
				continue
			}
			if err = save(file, report); err != nil {
				slog.Warn("media cache write failed")
			}
		}
		job, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := up.Do(job, "POST", "/api/agent/media", report, nil)
		cancel()
		if err != nil {
			slog.Warn("media report delivery failed; will retry")
			if !pause(ctx, time.Minute) {
				return
			}
			continue
		}
		if !pause(ctx, time.Until(next)) {
			return
		}
	}
}
