package meter

import (
	"context"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guanzihao166/Minging_Net_v2_agent/internal/control"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/journal"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
)

type resilientController struct {
	status atomic.Int32
	grants atomic.Int32
}

type staleLeaseController struct {
	resilientController
	stale atomic.Bool
}

func (c *staleLeaseController) Lease(ctx context.Context, l wire.Lease) (wire.LeaseResult, error) {
	if !l.Close && c.stale.CompareAndSwap(true, false) {
		return wire.LeaseResult{}, control.Error{Status: http.StatusConflict, Code: "lease_reopen_required"}
	}
	return c.resilientController.Lease(ctx, l)
}

func (c *resilientController) Lease(_ context.Context, l wire.Lease) (wire.LeaseResult, error) {
	if code := c.status.Load(); code != 200 {
		return wire.LeaseResult{}, control.Error{Status: int(code)}
	}
	return wire.LeaseResult{ID: l.ID, ExpiresAt: time.Now().Add(25 * time.Second)}, nil
}

func (c *resilientController) Grant(_ context.Context, g wire.GrantRequest) (wire.Grant, error) {
	c.grants.Add(1)
	if code := c.status.Load(); code != 200 {
		return wire.Grant{}, control.Error{Status: int(code)}
	}
	return wire.Grant{ID: g.ID, Bytes: g.Bytes, ExpiresAt: time.Now().Add(2 * time.Second)}, nil
}

func TestControllerOutageUsesCachedCredentialsAndRecovers(t *testing.T) {
	c := &resilientController{}
	c.status.Store(502)
	store, err := journal.Open(t.TempDir(), "outage-test")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	tracker := New(context.Background(), c, store)
	defer tracker.Stop()
	now := time.Now().UTC()
	s := wire.Snapshot{
		IssuedAt: now.Add(-2 * time.Minute), OfflineHours: 48, AcceptNew: true, OfflineBytes: 100 << 30, ValidUntil: now.Add(-time.Minute),
		Inbounds: []wire.Inbound{{ID: 1, Users: []wire.User{{ID: 12, Epoch: 3, ExpiresAt: now.Add(time.Hour), SpeedMbps: 20, MaxConnections: 1}}}},
		Offline:  []wire.OfflineAllowance{{InboundID: 1, UserID: 12, Epoch: 3, MaxBilledBytes: 100000, Multiplier: 100, Proof: "fixture"}},
	}
	tracker.Update(s)
	source := netip.MustParseAddr("192.0.2.5")
	f, err := tracker.Admit(context.Background(), noOpCloser{}, "inbound-1", "12", source)
	if err != nil {
		t.Fatal(err)
	}
	if f2, err := tracker.Admit(context.Background(), noOpCloser{}, "inbound-1", "12", netip.MustParseAddr("192.0.2.6")); err == nil {
		f2.Close()
		t.Fatal("outage bypassed the source limit")
	}
	g, err := f.Permit(500)
	if err != nil || g.Bytes != 500 || c.grants.Load() != 0 {
		t.Fatal("did not grant cached traffic during outage", g, err)
	}
	if err = f.Settle(g, 400, 100); err != nil {
		t.Fatal(err)
	}
	f.Close()
	batch, err := store.Pending()
	if err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, e := range batch.Items {
		if e.Upload == 400 && e.Download == 100 && !e.At.Before(now.Truncate(time.Microsecond)) {
			seen = true
		}
	}
	if !seen {
		t.Fatal("usage not journaled", batch)
	}
	c.status.Store(200)
	tracker.Update(s)
	f, err = tracker.Admit(context.Background(), noOpCloser{}, "inbound-1", "12", source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Permit(10); err != nil || c.grants.Load() == 0 {
		t.Fatal("live metering did not resume", err)
	}
	tracker.Update(wire.Snapshot{})
	if f.Context().Err() == nil {
		t.Fatal("new snapshot did not revoke the open connection")
	}
	tracker.Update(s)
	c.status.Store(403)
	if f, err = tracker.Admit(context.Background(), noOpCloser{}, "inbound-1", "12", source); err == nil {
		f.Close()
		t.Fatal("authenticated denial fell back to cached authorization")
	}
	c.status.Store(503)
	s.Inbounds[0].Users[0].ExpiresAt = now.Add(-time.Minute)
	tracker.Update(s)
	if f, err = tracker.Admit(context.Background(), noOpCloser{}, "inbound-1", "12", source); err == nil {
		f.Close()
		t.Fatal("expiry was ignored during an outage")
	}
}

func TestLongOutageRenewsLeaseWithNewRemoteID(t *testing.T) {
	ctrl := &staleLeaseController{}
	ctrl.status.Store(http.StatusOK)
	store, err := journal.Open(t.TempDir(), "stale-lease-test")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	tracker := New(context.Background(), ctrl, store)
	defer tracker.Stop()
	tracker.Update(wire.Snapshot{ValidUntil: time.Now().Add(time.Minute), Inbounds: []wire.Inbound{{ID: 1, Users: []wire.User{{ID: 1, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour), SpeedMbps: 100}}}}})
	f, err := tracker.Admit(context.Background(), noOpCloser{}, "inbound-1", "1")
	if err != nil {
		t.Fatal(err)
	}
	local := f.f.lease.ID
	ctrl.stale.Store(true)
	id, err := f.f.renewLease(true)
	if err != nil || len(id) != 32 || id == local || f.f.lease.ID != local {
		t.Fatal("long outage did not revalidate the lease without changing the local flow", err)
	}
	ctrl.status.Store(http.StatusConflict)
	if _, err := f.f.renewLease(true); err == nil || f.f.remoteLeaseID != id {
		t.Fatal("a generic conflict retried with a different lease")
	}
}

func TestOfflinePolicyAndRejectionAfterRestart(t *testing.T) {
	c := &resilientController{}
	c.status.Store(503)
	dir := t.TempDir()
	now := time.Now().UTC()
	s := wire.Snapshot{IssuedAt: now.Add(-47 * time.Hour), OfflineHours: 48, OfflineBytes: 100 << 30, AcceptNew: true,
		Inbounds: []wire.Inbound{{ID: 1, Users: []wire.User{{ID: 2, Epoch: 1, ExpiresAt: now.Add(2 * time.Hour), MaxConnections: 1, SpeedMbps: 1}}}},
		Offline:  []wire.OfflineAllowance{{InboundID: 1, UserID: 2, Epoch: 1, MaxBilledBytes: 500, Multiplier: 100, Proof: "ok"}}}
	for round := 0; round < 3; round++ {
		store, e := journal.Open(dir, "secret")
		if e != nil {
			t.Fatal(e)
		}
		tr := New(context.Background(), c, store)
		if round == 0 {
			if e = store.SaveSnapshot(s); e != nil {
				t.Fatal(e)
			}
		} else {
			s, e = store.LoadSnapshot()
			if e != nil {
				t.Fatal(e)
			}
			s.Restoring = true
		}
		tr.Update(s)
		try := func(want bool) {
			f, err := tr.Admit(context.Background(), noOpCloser{}, "inbound-1", "2")
			if (err == nil) != want {
				t.Fatalf("round %d admission want=%v err=%v", round, want, err)
			}
			if err == nil {
				rows := tr.Active()
				if len(rows) != 1 || !tr.Disconnect(rows[0].ID) || f.Context().Err() == nil {
					t.Fatal("disconnect failed")
				}
			}
		}
		switch round {
		case 0:
			try(true)
			s.AcceptNew = false
			tr.Update(s)
			try(false)
			s.AcceptNew = true
			s.IssuedAt = now.Add(-49 * time.Hour)
			tr.Update(s)
			try(false)
		case 1:
			try(true)
			s.Restoring = false
			tr.Update(s)
			c.status.Store(403)
			try(false)
			c.status.Store(503)
			try(false)
		case 2:
			try(false)
			tr.ControlFailure(control.Error{Status: 401})
			tr.ControlFailure(control.ErrUnavailable)
			if tr.Offline() {
				t.Fatal("node refusal became renewable")
			}
			try(false)
		}
		tr.Stop()
		store.Close()
	}
}
