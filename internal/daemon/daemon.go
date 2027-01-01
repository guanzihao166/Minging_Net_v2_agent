package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/control"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/engine"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/journal"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/media"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/meter"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/realityprobe"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type Daemon struct {
	config    control.Config
	client    *control.Client
	store     *journal.Store
	tracker   *meter.Tracker
	engine    *engine.Engine
	version   string
	mu        sync.Mutex
	lastError string
	metrics   metricsState
	probing   atomic.Bool
}

func Load(path string) (control.Config, error) {
	var c control.Config
	file, e := os.Open(path)
	if e != nil {
		return c, e
	}
	defer file.Close()
	info, e := file.Stat()
	if e != nil {
		return c, e
	}
	if !info.Mode().IsRegular() || (info.Mode().Perm()&0077 != 0 && !managedConfigMode(info)) {
		return c, errors.New("agent configuration must be private or root-owned with read-only access for the Agent group")
	}
	raw, e := io.ReadAll(file)
	if e != nil {
		return c, e
	}
	if e = json.Unmarshal(raw, &c); e != nil {
		return c, e
	}
	e = c.Validate()
	return c, e
}
func Run(ctx context.Context, c control.Config, version string) error {
	client, e := control.New(c)
	if e != nil {
		return e
	}
	store, e := journal.Open(c.StateDirectory, c.Token)
	if e != nil {
		return e
	}
	defer store.Close()
	certificate, pin, e := managementCertificate(c.StateDirectory)
	if e != nil {
		return e
	}
	d := &Daemon{config: c, client: client, store: store, version: version}
	d.tracker = meter.New(ctx, client, store)
	d.engine = engine.New(ctx, c.TLSDirectory, d.tracker, store.SaveSnapshot, d.tracker.Update, d.tracker.CloseInbound)
	defer d.tracker.Stop()
	defer d.engine.Close()
	// No listener accepts proxy traffic before previous usage intents are recovered.
	if e = d.recover(ctx); e != nil {
		return e
	}
	store.Event("start", "Agent 启动 · "+version)
	if previous, err := store.LoadSnapshot(); err == nil {
		previous.Restoring = true
		if previous.ServerID == c.ServerID && engine.ValidateSnapshot(previous, c.ServerID) == nil {
			if err = d.engine.Apply(previous); err != nil {
				d.error("上次配置恢复失败，等待主控配置")
			}

		}
	}
	handler := http.NewServeMux()
	handler.HandleFunc("GET /v1/connections", d.connections)
	handler.HandleFunc("POST /v1/disconnect", d.disconnect)
	handler.HandleFunc("PUT /v1/config", d.apply)
	handler.HandleFunc("POST /v1/reality/probe", d.realityProbe)
	handler.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"version": version, "healthy": d.tracker.Healthy()})
	})
	server := &http.Server{Addr: c.Listen, Handler: d.authenticate(handler), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	listener, e := net.Listen("tcp", c.Listen)
	if e != nil {
		return e
	}
	defer listener.Close()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(tls.NewListener(listener, server.TLSConfig)) }()
	go d.runOperations(ctx)
	enrolled := false
	configTick := time.NewTicker(15 * time.Second)
	defer configTick.Stop()
	reportTick := time.NewTicker(3 * time.Second)
	defer reportTick.Stop()
	go d.reportWebsites(ctx)
	watchTick := time.NewTicker(time.Second)
	defer watchTick.Stop()
	syncConfig := func() {
		job, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		if !enrolled {
			e := client.Do(job, "POST", "/api/agent/enroll", map[string]string{"certificate_pin": pin, "version": version}, nil)
			if e != nil {
				if ctx.Err() == nil {
					d.tracker.ControlFailure(e)
				}
				d.error("控制器登记失败")
				return
			}
			enrolled = true
		}
		var snapshot wire.Snapshot
		if e := client.Do(job, "GET", "/api/agent/config", nil, &snapshot); e != nil {
			if ctx.Err() == nil {
				d.tracker.ControlFailure(e)
			}
			d.error("控制器配置拉取失败")
			return
		}
		if e = engine.ValidateSnapshot(snapshot, c.ServerID); e != nil {
			d.tracker.ControlFailure(e)
			d.error("控制器配置已过期或版本不符")
			return
		}
		if e = d.engine.Apply(snapshot); e != nil {
			d.tracker.ControlFailure(e)
			d.error("协议配置应用失败，已尝试恢复上一版本")
			return
		}
		d.error("")
	}
	syncConfig()
	go media.Run(ctx, client, c.StateDirectory, c.ServerID, func() bool {
		snapshot := d.engine.Snapshot()
		return len(snapshot.Inbounds) > 0 && snapshot.ValidUntil.After(time.Now())
	})
	for {
		select {
		case <-ctx.Done():
			d.tracker.Stop()
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			server.Shutdown(shutdown)
			d.report(shutdown)
			return nil
		case err := <-serveErr:
			if !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		case <-configTick.C:
			syncConfig()
			if err := d.recoverPending(ctx); err != nil {
				d.error("中断计量核对暂未完成")
			}
		case <-reportTick.C:
			d.report(ctx)
		case <-watchTick.C:
			s := d.engine.Snapshot()
			if !s.ValidUntil.IsZero() && !s.Deadline().After(time.Now()) {
				d.tracker.CloseInbound(0)
			}
		}
	}
}

func (d *Daemon) reportWebsites(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			batch := d.tracker.WebsiteBatch()
			if len(batch) == 0 {
				continue
			}
			input := struct {
				Events []wire.WebsiteEvent `json:"events"`
			}{Events: batch}
			if err := d.client.Do(ctx, "POST", "/api/agent/website-audit", input, nil); err == nil {
				d.tracker.AckWebsiteBatch(batch)
			}
		}
	}
}
func (d *Daemon) error(message string) {
	d.mu.Lock()
	changed := d.lastError != message
	d.lastError = message
	d.mu.Unlock()
	if changed && message != "" {
		d.store.Event("warning", message)
		slog.Warn(message)
	}
}
func (d *Daemon) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		ip, e := netip.ParseAddr(host)
		if e != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		allowed := false
		for _, s := range d.config.ControllerIPs {
			p, _ := netip.ParsePrefix(s)
			if p.Contains(ip.Unmap()) {
				allowed = true
			}
		}
		if !allowed {
			http.Error(w, "forbidden", 403)
			return
		}
		body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<20))
		if e != nil || !wire.ValidSignature(r, d.config.Token, body, time.Now()) {
			http.Error(w, "authentication failed", 401)
			return
		}
		nonce := r.Header.Get("X-Mnet-Nonce")
		fresh, err := d.store.UseNonce(nonce)
		if err != nil {
			http.Error(w, "replay protection unavailable", 503)
			return
		}
		if !fresh {
			http.Error(w, "replayed", 409)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		w.Header().Set("Content-Type", "application/json")
		next.ServeHTTP(w, r)
	})
}

func (d *Daemon) apply(w http.ResponseWriter, r *http.Request) {
	var s wire.Snapshot
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&s) != nil || decoder.Decode(new(any)) != io.EOF || engine.ValidateSnapshot(s, d.config.ServerID) != nil {
		http.Error(w, "invalid configuration", 400)
		return
	}
	if e := d.engine.Apply(s); e != nil {
		d.error("协议配置应用失败，已尝试恢复上一版本")
		http.Error(w, "configuration application failed", 422)
		return
	}
	d.error("")
	json.NewEncoder(w).Encode(map[string]string{"revision": s.Revision})
}

// realityProbe measures REALITY target candidates from this node for the
// controller's target picker. One measurement runs at a time.
func (d *Daemon) realityProbe(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Targets []realityprobe.Target `json:"targets"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || len(input.Targets) == 0 || len(input.Targets) > realityprobe.MaxTargets {
		http.Error(w, "invalid probe request", 400)
		return
	}
	if !d.probing.CompareAndSwap(false, true) {
		http.Error(w, "probe already running", 429)
		return
	}
	defer d.probing.Store(false)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	json.NewEncoder(w).Encode(map[string]any{"results": realityprobe.Probe(ctx, input.Targets, false)})
}
func (d *Daemon) recover(_ context.Context) error {
	entries, err := d.store.Entries()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Report.Offline != nil && entry.State == "inflight" {
			// Only bytes already recorded as transferred survive a crash.
			err = d.store.Settle(entry.Request.ID, 0, 0)
		} else if entry.State == "requested" {
			err = d.store.Abandon(entry.Request.ID)
		} else if entry.State == "inflight" {
			entry.State = "uncertain"
			err = d.store.Put(entry)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *Daemon) recoverPending(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	entries, e := d.store.Entries()
	if e != nil {
		return e
	}
	processed := 0
	for _, entry := range entries {
		if processed >= 100 {
			break
		}
		if entry.Report.Offline != nil || entry.UpdatedAt.After(time.Now().Add(-30*time.Second)) || (entry.State != "abandoned" && entry.State != "uncertain") {
			continue
		}
		processed++
		grant, err := d.client.GrantStatus(ctx, entry.Request.ID)
		if err != nil {
			var remote control.Error
			if errors.As(err, &remote) && remote.Status == 404 {
				if entry.Report.Upload+entry.Report.Download > 0 {
					continue
				}
				if e = d.store.Drop(entry.Request.ID); e != nil {
					return e
				}
				continue
			}
			return errors.New("usage recovery requires the controller")
		}
		if grant.Closed {
			if e = d.store.Drop(entry.Request.ID); e != nil {
				return e
			}
			continue
		}
		entry.Grant = grant
		if entry.State == "requested" || entry.State == "abandoned" {
			entry.State = "inflight"
			if e = d.store.Put(entry); e != nil {
				return e
			}
			if e = d.store.Settle(entry.Request.ID, 0, 0); e != nil {
				return e
			}
		} else {
			// A crash between socket I/O and durable settlement leaves an ambiguous
			// bounded grant. Hold that reservation for explicit reconciliation;
			// allocated bytes are not evidence of actual network traffic.
			entry.State = "uncertain"
			if e = d.store.Put(entry); e != nil {
				return e
			}
		}
	}
	return nil
}
func (d *Daemon) report(ctx context.Context) {
	id, e := control.RandomID()
	if e != nil {
		return
	}
	s := d.engine.Snapshot()
	connections := d.tracker.Connections()
	count := 0
	for _, v := range connections {
		count += v.Count
	}
	up, down := d.store.Totals()
	d.mu.Lock()
	message := d.lastError
	d.mu.Unlock()
	if entries, err := d.store.Entries(); err == nil {
		for _, entry := range entries {
			if entry.State == "uncertain" {
				message = "存在待人工核对的中断流量预留"
				break
			}
		}
	}
	report := wire.Report{ID: id, At: time.Now().UTC(), Revision: s.Revision, Healthy: d.tracker.Healthy() && message == "" && s.ValidUntil.After(time.Now()), Error: message, Version: d.version, Connections: connections, Metrics: d.metrics.sample(up, down, count)}
	raw, e := d.store.QueueReport(report)
	if e != nil {
		d.error("计量日志写入失败")
		return
	}
	job, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var ack struct {
		OK bool `json:"ok"`
	}
	if e = d.client.DoRaw(job, "POST", "/api/agent/report", raw, &ack); e == nil && ack.OK {
		if e = d.store.AckReport(raw); e != nil {
			d.error("计量确认写入失败")
		} else if e = d.writeStatus(report.Healthy); e != nil {
			d.error("健康状态写入失败")
		}
	}
}
