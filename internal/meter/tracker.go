package meter

import (
	"context"
	"errors"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/control"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/journal"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/website"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Controller interface {
	Lease(context.Context, wire.Lease) (wire.LeaseResult, error)
	Grant(context.Context, wire.GrantRequest) (wire.Grant, error)
}
type Tracker struct {
	websiteMu     sync.Mutex
	websiteEvents map[string]wire.WebsiteEvent
	blocked       atomic.Bool
	outage        atomic.Bool
	denied        map[offlineSubject]bool
	generation    uint64
	until         time.Time
	mu            sync.RWMutex
	ctx           context.Context
	client        Controller
	store         *journal.Store
	snapshot      wire.Snapshot
	flows         map[string]*flow
	allowances    map[offlineSubject]wire.OfflineAllowance
	offlineRates  map[int64]*rate.Limiter

	failed   atomic.Bool
	stopping atomic.Bool
	workMu   sync.Mutex
	work     sync.WaitGroup
}

type offlineSubject struct {
	inbound, user, epoch int64
}

type flow struct {
	// Guarded by tracker.mu. Keep both names only for the lifetime of this flow.
	observed, target     string
	uploaded, downloaded atomic.Int64
	sampleMu             sync.Mutex
	sampleAt             time.Time
	sampleBytes, bps     int64
	started              time.Time
	tracker              *Tracker
	ctx                  context.Context
	cancel               context.CancelFunc
	lease                wire.Lease
	leaseMu              sync.Mutex
	remoteLeaseID        string // Protected by leaseMu; the local flow ID never changes.
	until                atomic.Int64
	closer               io.Closer
	once                 sync.Once
	creditMu             sync.Mutex
	credits              []*credit
	tickets              map[string]creditTicket
	fetching             bool
	fetchDone            chan struct{}
	fetchErr             error
	creditSize           int64
	creditMax            int64
	ticketSequence       uint64
}

func New(ctx context.Context, c Controller, s *journal.Store) *Tracker {
	return &Tracker{ctx: ctx, websiteEvents: make(map[string]wire.WebsiteEvent), denied: map[offlineSubject]bool{}, client: c, store: s, flows: map[string]*flow{}, offlineRates: map[int64]*rate.Limiter{}}
}
func (t *Tracker) begin() bool {
	t.workMu.Lock()
	defer t.workMu.Unlock()
	if t.stopping.Load() {
		return false
	}
	t.work.Add(1)
	return true
}

// Stop rejects new work, interrupts blocked sockets and waits for durable settlements.
func (t *Tracker) Stop() {
	t.workMu.Lock()
	t.stopping.Store(true)
	t.workMu.Unlock()
	t.CloseInbound(0)
	t.work.Wait()
}
func (t *Tracker) Update(s wire.Snapshot) {
	allowances := make(map[offlineSubject]wire.OfflineAllowance, len(s.Offline))
	rates := make(map[int64]*rate.Limiter)
	var revoked []*flow
	t.mu.Lock()
	for _, a := range s.Offline {
		allowances[offlineSubject{a.InboundID, a.UserID, a.Epoch}] = a
		if limiter := t.offlineRates[a.UserID]; limiter != nil {
			rates[a.UserID] = limiter
		}
	}
	policy := s.WebsitePolicy
	old := t.snapshot.WebsitePolicy
	recheck := policy != nil && len(policy.Rules) > 0 && (old == nil || !slices.Equal(old.Rules, policy.Rules))
	t.snapshot, t.allowances, t.offlineRates = s, allowances, rates
	t.until = s.Deadline()
	t.generation = s.Generation
	if s.Restoring && t.store != nil {
		t.restoreLocked()
	}
	if s.Generation == 0 && !s.Restoring {
		t.denied = make(map[offlineSubject]bool)
		t.blocked.Store(false)

		if t.outage.Swap(false) {
			t.store.Event("online", "主控已恢复，正在同步离线用量")
		}
	}
	for _, f := range t.flows {
		if _, ok := t.cachedUserLocked(f.lease); !ok {
			revoked = append(revoked, f)
			continue
		}
		if recheck && (f.observed != "" || f.target != "") {
			// An established stream cannot accept a replacement notice page.
			// Close it now, then let the next handshake receive the notice.
			if _, action := website.Decide(policy, f.observed, f.target); action != "allow" {
				revoked = append(revoked, f)
			}
		}
	}
	// close() removes the flow and settles its credits; never run it under mu.
	t.mu.Unlock()
	for _, f := range revoked {
		f.close()
	}
}

func (t *Tracker) cachedUserLocked(lease wire.Lease) (wire.User, bool) {
	if t.stopping.Load() || t.failed.Load() || t.blocked.Load() || !t.until.After(time.Now()) {
		return wire.User{}, false
	}
	now := time.Now()
	for _, in := range t.snapshot.Inbounds {
		if in.ID != lease.InboundID {
			continue
		}
		for _, u := range in.Users {
			if u.ID == lease.UserID && u.Epoch == lease.Epoch && u.ExpiresAt.After(now) {
				return u, true
			}
		}
	}
	return wire.User{}, false
}

func (f *flow) active() bool {
	if f.ctx.Err() != nil {
		return false
	}
	f.tracker.mu.RLock()
	defer f.tracker.mu.RUnlock()
	_, ok := f.tracker.cachedUserLocked(f.lease)
	return ok
}

func (t *Tracker) lookup(inbound, user string, source netip.Addr) (int64, wire.User, bool) {
	iid, e := strconv.ParseInt(strings.TrimPrefix(inbound, "inbound-"), 10, 64)
	if e != nil || !strings.HasPrefix(inbound, "inbound-") {
		return 0, wire.User{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.stopping.Load() || t.failed.Load() || t.blocked.Load() || !t.until.After(time.Now()) {
		return 0, wire.User{}, false
	}
	for _, i := range t.snapshot.Inbounds {
		if i.ID != iid {
			continue
		}
		for _, u := range i.Users {
			match := user != "" && user == strconv.FormatInt(u.ID, 10)
			if i.Protocol == "wireguard" {
				match = source.IsValid() && source.Unmap().String() == u.Credential.Address
			}
			if match && u.ExpiresAt.After(time.Now()) {
				return iid, u, true
			}
		}
	}
	return 0, wire.User{}, false
}
func (t *Tracker) admit(ctx context.Context, c io.Closer, m adapter.InboundContext) (*flow, error) {
	return t.admitUser(ctx, c, m.Inbound, m.User, m.Source.Addr)
}
func (t *Tracker) admitUser(ctx context.Context, c io.Closer, inbound, user string, source netip.Addr) (*flow, error) {
	if !t.begin() {
		return nil, net.ErrClosed
	}
	defer t.work.Done()
	iid, u, ok := t.lookup(inbound, user, source)
	if !ok {
		return nil, errors.New("inactive user")
	}
	id, e := control.RandomID()
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(ctx)
	lease := wire.Lease{ID: id, UserID: u.ID, InboundID: iid, Epoch: u.Epoch}
	if source.IsValid() {
		lease.SourceIP = source.Unmap().String()
	}
	reply, e := t.requestLease(ctx, lease)
	offline := e != nil && control.Unavailable(e)
	if err := ctx.Err(); err != nil {
		cancel()
		return nil, err
	}
	if e != nil && !offline {
		cancel()
		return nil, e
	}
	f := &flow{started: time.Now(), tracker: t, ctx: ctx, cancel: cancel, lease: lease, remoteLeaseID: lease.ID, closer: c, tickets: map[string]creditTicket{}}
	f.creditMax = min(int64(1048576), max(int64(65536), int64(u.SpeedMbps)*125000/5))
	f.creditSize = 4096
	if !offline {
		f.until.Store(reply.ExpiresAt.Add(-time.Second).UnixNano())
	}
	t.mu.Lock()
	current, active := t.cachedUserLocked(lease)
	if !active || (offline && !t.offlineAdmissionLocked(lease, current.MaxConnections)) {
		t.mu.Unlock()
		if offline {
			cancel()
			return nil, errors.New("cached connection admission denied")
		}
		f.close()
		return nil, errors.New("configuration changed")
	}
	t.flows[id] = f
	t.mu.Unlock()
	go f.keepAlive()
	return f, nil
}

func (t *Tracker) controllerDown() bool {
	return t.outage.Load()
}

func (t *Tracker) noteOutage() {

	if !t.outage.Swap(true) {
		t.store.Event("offline", "主控暂时不可达，按缓存策略计量")
	}
}

func (t *Tracker) requestLease(ctx context.Context, lease wire.Lease) (wire.LeaseResult, error) {
	if t.controllerDown() {
		return wire.LeaseResult{}, control.ErrUnavailable
	}
	job, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	reply, err := t.client.Lease(job, lease)
	if err != nil {
		t.markDenial(lease, err)
		if control.Unavailable(err) && ctx.Err() == nil {
			t.noteOutage()
		}
		return reply, err
	}
	if reply.ID != lease.ID || !reply.ExpiresAt.After(time.Now()) {
		return reply, errors.New("invalid lease response")
	}
	return reply, nil
}

func (f *flow) renewLease(force bool) (string, error) {
	f.leaseMu.Lock()
	defer f.leaseMu.Unlock()
	if !force && time.Now().UnixNano() < f.until.Load() {
		return f.remoteLeaseID, nil
	}
	l := f.lease
	l.ID = f.remoteLeaseID
	reply, err := f.tracker.requestLease(f.ctx, l)
	var remote control.Error
	if errors.As(err, &remote) && remote.Status == http.StatusConflict && remote.Code == "lease_reopen_required" {
		id, e := control.RandomID()
		if e != nil {
			return "", e
		}
		// A new ID goes through the controller's current entitlement and
		// source-IP checks. An explicitly closed lease never takes this path.
		f.remoteLeaseID, l.ID = id, id
		reply, err = f.tracker.requestLease(f.ctx, l)
	}
	if err != nil {
		f.until.Store(0)
		return "", err
	}
	f.until.Store(reply.ExpiresAt.Add(-time.Second).UnixNano())
	return f.remoteLeaseID, nil
}

func (f *flow) keepAlive() {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	defer f.close()
	for {
		select {
		case <-f.ctx.Done():
			return
		case <-tick.C:
			if !f.active() {
				return
			}
			if _, err := f.renewLease(true); err != nil && (!control.Unavailable(err) || !f.canContinue()) {
				return
			}
		}
	}
}

func (t *Tracker) offlineAdmissionLocked(lease wire.Lease, limit int) bool {
	k := offlineSubject{lease.InboundID, lease.UserID, lease.Epoch}
	if _, ok := t.allowances[k]; !ok || !t.snapshot.AcceptNew || t.denied[k] || limit < 1 {
		return false
	}
	a := t.allowances[k]
	a.Generation = t.generation
	a.Limit = t.snapshot.OfflineBytes
	if !t.store.Available(a) {
		return false
	}
	seen := map[string]bool{}
	for _, f := range t.flows {
		if f.lease.UserID == lease.UserID {
			seen[sourceKey(f.lease)] = true
		}
	}
	return seen[sourceKey(lease)] || len(seen) < limit
}

func sourceKey(lease wire.Lease) string {
	if lease.SourceIP != "" {
		return lease.SourceIP
	}
	return "legacy:" + lease.ID
}

func (f *flow) reserveOffline(n int) (wire.Grant, error) {
	t := f.tracker
	t.mu.Lock()
	u, active := t.cachedUserLocked(f.lease)
	a, allowed := t.allowances[offlineSubject{f.lease.InboundID, f.lease.UserID, f.lease.Epoch}]
	if !active || !allowed || u.SpeedMbps < 1 {
		t.mu.Unlock()
		return wire.Grant{}, errors.New("no current cached usage allowance")
	}
	bytesPerSecond := int64(u.SpeedMbps) * 125000
	burst := int(min(int64(1<<20), max(int64(65536), bytesPerSecond/5)))
	limiter := t.offlineRates[u.ID]
	if limiter == nil {
		limiter = rate.NewLimiter(rate.Limit(bytesPerSecond), burst)
		t.offlineRates[u.ID] = limiter
	} else if limiter.Limit() != rate.Limit(bytesPerSecond) {
		limiter.SetLimit(rate.Limit(bytesPerSecond))
		limiter.SetBurst(burst)
	}
	t.mu.Unlock()
	if err := limiter.WaitN(f.ctx, min(n, burst)); err != nil {
		return wire.Grant{}, err
	}
	id, err := control.RandomID()
	if err != nil {
		return wire.Grant{}, err
	}
	t.mu.RLock()
	u, active = t.cachedUserLocked(f.lease)
	a, allowed = t.allowances[offlineSubject{f.lease.InboundID, f.lease.UserID, f.lease.Epoch}]
	if f.ctx.Err() != nil || !active || !allowed || t.denied[offlineSubject{f.lease.InboundID, f.lease.UserID, f.lease.Epoch}] {
		t.mu.RUnlock()
		return wire.Grant{}, errors.New("cached entitlement is inactive")
	}
	a.Generation = t.generation
	a.Limit = t.snapshot.OfflineBytes
	expiry := u.ExpiresAt
	if t.until.Before(expiry) {
		expiry = t.until
	}
	g, err := t.store.ReserveOffline(wire.GrantRequest{ID: id, LeaseID: f.lease.ID, InboundID: f.lease.InboundID, UserID: u.ID, Epoch: u.Epoch, Bytes: int64(min(n, burst))}, a, expiry)
	t.mu.RUnlock()
	if err != nil && !errors.Is(err, journal.ErrOfflineBudget) {
		t.failed.Store(true)
	}
	return g, err
}

func (f *flow) close() {
	f.once.Do(func() {
		f.cancel()
		f.closer.Close()
		f.retireCredits()
		t := f.tracker
		t.mu.Lock()
		delete(t.flows, f.lease.ID)
		t.mu.Unlock()
		if t.controllerDown() {
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			f.leaseMu.Lock()
			l := f.lease
			l.ID = f.remoteLeaseID
			f.leaseMu.Unlock()
			l.Close = true
			t.client.Lease(ctx, l)
		}()
	})
}
func (t *Tracker) CloseInbound(id int64) {
	t.mu.RLock()
	all := []*flow{}
	for _, f := range t.flows {
		if id == 0 || f.lease.InboundID == id {
			all = append(all, f)
		}
	}
	t.mu.RUnlock()
	for _, f := range all {
		f.close()
	}
}
func (t *Tracker) Connections() []wire.UserConnections {
	t.mu.RLock()
	defer t.mu.RUnlock()
	ips := map[int64]map[string]bool{}
	for _, f := range t.flows {
		if ips[f.lease.UserID] == nil {
			ips[f.lease.UserID] = map[string]bool{}
		}
		ips[f.lease.UserID][sourceKey(f.lease)] = true
	}
	out := []wire.UserConnections{}
	for id, addresses := range ips {
		out = append(out, wire.UserConnections{UserID: id, Count: len(addresses)})
	}
	return out
}
func (t *Tracker) Healthy() bool { return !t.failed.Load() }

// Flow is one admitted connection of a core that does not use the sing-box
// router tracker. Every byte must be permitted before it is forwarded and
// settled afterwards, exactly as the sing-box connection wrappers do.
type Flow struct{ f *flow }

// Admit leases a connection for user (the decimal user ID) on inbound
// ("inbound-<id>"). Closing c must interrupt the connection's transfers.
func (t *Tracker) Admit(ctx context.Context, c io.Closer, inbound, user string, addresses ...netip.Addr) (*Flow, error) {
	var source netip.Addr
	if len(addresses) > 0 {
		source = addresses[0]
	}
	f, e := t.admitUser(ctx, c, inbound, user, source)
	if e != nil {
		return nil, e
	}
	return &Flow{f}, nil
}

// Enter registers in-flight work so Stop waits for its settlement; callers
// must call Leave when Enter returned true.
func (t *Tracker) Enter() bool { return t.begin() }
func (t *Tracker) Leave()      { t.work.Done() }

// Permit reserves at most n bytes (1..65536) from the controller.
func (x *Flow) Permit(n int) (wire.Grant, error) { return x.f.permit(n) }

// Settle durably records the bytes actually forwarded under grant g.
func (x *Flow) Settle(g wire.Grant, up, down int64) error { return x.f.settle(g, up, down) }

// Close ends the lease and interrupts the connection.
func (x *Flow) Close() { x.f.close() }

// Context is cancelled when the lease ends.
func (x *Flow) Context() context.Context { return x.f.ctx }
func (f *flow) fetchGrant(n int) (wire.Grant, error) {
	t := f.tracker
	if n < 1 || n > 1048576 || !f.active() {
		return wire.Grant{}, errors.New("lease inactive")
	}
	if t.controllerDown() {
		return f.reserveOffline(n)
	}
	leaseID, err := f.renewLease(false)
	if err != nil {
		if control.Unavailable(err) && f.ctx.Err() == nil {
			return f.reserveOffline(n)
		}
		return wire.Grant{}, err
	}
	id, e := control.RandomID()
	if e != nil {
		return wire.Grant{}, e
	}
	req := wire.GrantRequest{ID: id, LeaseID: leaseID, UserID: f.lease.UserID, InboundID: f.lease.InboundID, Epoch: f.lease.Epoch, Bytes: int64(n)}
	entry := journal.Entry{Request: req, State: "requested"}
	if e = t.store.Put(entry); e != nil {
		t.failed.Store(true)
		return wire.Grant{}, e
	}
	pending := true
	defer func() {
		if pending {
			if err := t.store.Abandon(id); err != nil {
				t.failed.Store(true)
			}
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	var g wire.Grant
	for {
		job, cancel := context.WithDeadline(f.ctx, deadline)
		g, e = t.client.Grant(job, req)
		cancel()
		if e == nil {
			break
		}
		if f.ctx.Err() != nil {
			return g, f.ctx.Err()
		}
		t.markDenial(f.lease, e)
		if control.Unavailable(e) {
			t.noteOutage()
			f.until.Store(0)
			return f.reserveOffline(n)
		}
		var remote control.Error
		if errors.As(e, &remote) {
			if remote.Status == 429 && time.Now().Before(deadline) {
				timer := time.NewTimer(remote.Wait)
				select {
				case <-timer.C:
					if t.controllerDown() {
						return g, e
					}
					continue
				case <-f.ctx.Done():
					timer.Stop()
					return g, f.ctx.Err()
				}
			}
			if remote.Status == 400 || remote.Status == 401 || remote.Status == 403 {
				if err := t.store.Drop(id); err != nil {
					t.failed.Store(true)
					return g, err
				}
			}
		}
		return g, e
	}
	if g.ID != id || g.Bytes < 1 || g.Bytes > int64(n) || g.ExpiresAt.IsZero() {
		return g, errors.New("invalid grant response")
	}
	entry.Grant = g
	entry.State = "inflight"
	if e = t.store.Put(entry); e != nil {
		t.failed.Store(true)
		return g, e
	}
	pending = false
	if !g.ExpiresAt.Add(-200 * time.Millisecond).After(time.Now()) {
		if err := t.store.Settle(id, 0, 0); err != nil {
			t.failed.Store(true)
			return g, err
		}
		return g, errors.New("grant expired in transit")
	}
	return g, nil
}

func (t *Tracker) RoutedConnection(ctx context.Context, c net.Conn, m adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	// Transfer the core's handshake cache before copy/close goroutines start.
	var cached []byte
	if reader, ok := c.(N.CachedReader); ok {
		if b := reader.ReadCached(); b != nil {
			cached = append(cached, b.Bytes()...)
			b.Release()
		}
	}
	f, e := t.admit(ctx, c, m)
	if e != nil {
		c.Close()
		return c
	}
	return &meteredConn{Conn: c, f: f, cached: cached}
}
func (t *Tracker) RoutedPacketConnection(ctx context.Context, c N.PacketConn, m adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	var cached []byte
	var destination M.Socksaddr
	if reader, ok := c.(N.CachedPacketReader); ok {
		if packet := reader.ReadCachedPacket(); packet != nil {
			if packet.Buffer != nil {
				cached = append(cached, packet.Buffer.Bytes()...)
				packet.Buffer.Release()
			}
			destination = packet.Destination
			N.PutPacketBuffer(packet)
		}
	}
	f, e := t.admit(ctx, c, m)
	if e != nil {
		c.Close()
		return c
	}
	return &meteredPacket{PacketConn: c, f: f, cached: cached, destination: destination}
}

// No data may take the accelerated flow path: it has no pre-send grant hook.
type rejectedFlow struct{}

func (rejectedFlow) AttachFlow(h tun.FlowHandle)   { h.CloseFlow() }
func (rejectedFlow) CountForward(int)              {}
func (rejectedFlow) CountReverse(int)              {}
func (rejectedFlow) FlowEstablished()              {}
func (rejectedFlow) CloseFlow(tun.FlowCloseReason) {}
func (t *Tracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return rejectedFlow{}
}

type meteredConn struct {
	net.Conn
	f             *flow
	writeMu       sync.Mutex
	deadlineMu    sync.Mutex
	writeDeadline time.Time
	readMu        sync.Mutex
	cached        []byte
	readError     error
}

func (c *meteredConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !c.f.tracker.begin() {
		return 0, net.ErrClosed
	}
	defer c.f.tracker.work.Done()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(p) > 65536 {
		p = p[:65536]
	}
	var n int
	var e error
	if len(c.cached) > 0 {
		n = copy(p, c.cached)
		c.cached = c.cached[n:]
		if len(c.cached) == 0 {
			e, c.readError = c.readError, nil
		}
	} else {
		n, e = c.Conn.Read(p)
	}
	if n == 0 {
		return n, e
	}
	g, err := c.f.permit(n)
	if err != nil {
		c.f.close()
		return 0, err
	}
	if granted := int(g.Bytes); granted < n {
		// A partial quota grant must not discard bytes already read from TCP.
		// Retain them in stream order, including a deferred EOF, until a later
		// grant permits forwarding or the quota closes this connection.
		pending := make([]byte, n-granted+len(c.cached))
		copy(pending, p[granted:n])
		copy(pending[n-granted:], c.cached)
		c.cached = pending
		if e != nil {
			c.readError, e = e, nil
		}
		n = granted
	}
	if err = c.f.settle(g, int64(n), 0); err != nil {
		return 0, err
	}
	return n, e
}
func (c *meteredConn) Write(p []byte) (int, error) {
	if !c.f.tracker.begin() {
		return 0, net.ErrClosed
	}
	defer c.f.tracker.work.Done()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	total := 0
	for len(p) > 0 {
		g, e := c.f.permit(min(len(p), 65536))
		if e != nil {
			c.f.close()
			return total, e
		}
		deadline := g.ExpiresAt.Add(-200 * time.Millisecond)
		c.deadlineMu.Lock()
		if !c.writeDeadline.IsZero() && c.writeDeadline.Before(deadline) {
			deadline = c.writeDeadline
		}
		c.Conn.SetWriteDeadline(deadline)
		c.deadlineMu.Unlock()
		n, e := c.Conn.Write(p[:int(g.Bytes)])
		if err := c.f.settle(g, 0, int64(n)); err != nil {
			return total + n, err
		}
		total += n
		p = p[n:]
		if e != nil || n == 0 {
			if e == nil {
				e = io.ErrShortWrite
			}
			return total, e
		}
	}
	return total, nil
}
func (c *meteredConn) Close() error { c.f.close(); return nil }
func (c *meteredConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.writeDeadline = t
	return c.Conn.SetWriteDeadline(t)
}
func (c *meteredConn) SetDeadline(t time.Time) error {
	if e := c.SetWriteDeadline(t); e != nil {
		return e
	}
	return c.Conn.SetReadDeadline(t)
}

type meteredPacket struct {
	N.PacketConn
	f           *flow
	writeMu     sync.Mutex
	readMu      sync.Mutex
	cached      []byte
	destination M.Socksaddr
}

func (c *meteredPacket) FrontHeadroom() int { return N.CalculateFrontHeadroom(c.PacketConn) }
func (c *meteredPacket) RearHeadroom() int  { return N.CalculateRearHeadroom(c.PacketConn) }

func (c *meteredPacket) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	if !c.f.tracker.begin() {
		return M.Socksaddr{}, net.ErrClosed
	}
	defer c.f.tracker.work.Done()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	var d M.Socksaddr
	var e error
	for {
		if c.cached != nil {
			_, e = b.Write(c.cached)
			d = c.destination
			c.cached = nil
		} else {
			d, e = c.PacketConn.ReadPacket(b)
		}
		if e != nil {
			return d, e
		}
		if !d.IsDomain() || c.f.tracker.inspectWebsite(c.f.lease, "", d.Fqdn, "udp") == "allow" {
			break
		}
		// A UDP association can carry datagrams to multiple destinations.
		// Discard the blocked destination's packet and keep the association.
		b.Reset()
	}
	n := b.Len()
	g, e := c.f.permit(n)
	if e != nil {
		c.f.close()
		return d, e
	}
	if g.Bytes < int64(n) {
		c.f.settle(g, 0, 0)
		return d, errors.New("insufficient datagram quota")
	}
	if e = c.f.settle(g, int64(n), 0); e != nil {
		return d, e
	}
	return d, nil
}
func (c *meteredPacket) WritePacket(b *buf.Buffer, d M.Socksaddr) error {
	if !c.f.tracker.begin() {
		b.Release()
		return net.ErrClosed
	}
	defer c.f.tracker.work.Done()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n := b.Len()
	g, e := c.f.permit(n)
	if e != nil {
		b.Release()
		c.f.close()
		return e
	}
	if g.Bytes < int64(n) {
		b.Release()
		c.f.settle(g, 0, 0)
		return errors.New("insufficient datagram quota")
	}
	c.PacketConn.SetWriteDeadline(g.ExpiresAt.Add(-200 * time.Millisecond))
	e = c.PacketConn.WritePacket(b, d)
	if e != nil {
		c.f.settle(g, 0, 0)
		return e
	}
	return c.f.settle(g, 0, int64(n))
}
func (c *meteredPacket) Close() error { c.f.close(); return nil }
