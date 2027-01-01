package journal

import (
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
	bolt "github.com/sagernet/bbolt"
	"testing"
	"time"
)

func TestOfflineBudgetRestartReceiptAndRetention(t *testing.T) {
	dir := t.TempDir()
	open := func() *Store {
		s, e := Open(dir, "fixture")
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := open()
	now := time.Now().UTC()
	a := wire.OfflineAllowance{UserID: 3, Epoch: 2, InboundID: 1, Proof: "fixture", Multiplier: 150, Limit: 100, MaxBilledBytes: 165}
	req := wire.GrantRequest{ID: "grant1", UserID: 3, Epoch: 2, InboundID: 1, Bytes: 1024}
	snap := wire.Snapshot{IssuedAt: now, OfflineHours: 48, OfflineBytes: 100, Offline: []wire.OfflineAllowance{a}}
	if err := s.SaveSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	g, e := s.ReserveOffline(req, a, now.Add(time.Hour))
	if e != nil || g.Bytes != 100 {
		t.Fatal(g, e)
	}
	if e = s.Settle(g.ID, 40, 60); e != nil {
		t.Fatal(e)
	}
	batch, e := s.Pending()
	if e != nil || len(batch.Items) != 1 || batch.Items[0].Billed != 150 {
		t.Fatal(batch, e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s = open()
	defer s.Close()
	if s.Available(a) {
		t.Fatal("restart refilled budget")
	}
	retry, e := s.Pending()
	if e != nil || retry.ID != batch.ID {
		t.Fatal("lost pending batch", e)
	}
	if s.Confirm("wrong", now, now) == nil {
		t.Fatal("accepted wrong receipt")
	}
	snap.Generation = 1
	snap.RenewedUntil = now.Add(49 * time.Hour)
	if e = s.PersistManual(snap); e != nil {
		t.Fatal(e)
	}
	saved, e := s.LoadSnapshot()
	if e != nil || !saved.Deadline().Equal(snap.RenewedUntil) {
		t.Fatal("missing renewal", e)
	}
	a.Generation = 1
	req.ID = "grant2"
	g, e = s.ReserveOffline(req, a, now.Add(time.Hour))
	if e != nil || g.Bytes != 10 {
		t.Fatal("renewal must not refill plan", g, e)
	}
	if e = s.Settle(g.ID, 10, 0); e != nil {
		t.Fatal(e)
	}
	if e = s.Confirm(batch.ID, now, now); e != nil {
		t.Fatal(e)
	}
	if s.Available(a) {
		t.Fatal("ack without new snapshot refilled cached remaining quota")
	}
	snap.Generation = 0
	snap.IssuedAt = now.Add(time.Second)
	snap.RenewedUntil = time.Time{}
	if e = s.SaveSnapshot(snap); e != nil || !s.Available(a) {
		t.Fatal("fresh quota did not supersede credits", e)
	}
	check := func(elapsed time.Duration, want int) {
		if e := s.Prune(now.Add(elapsed)); e != nil {
			t.Fatal(e)
		}
		if e := s.db.View(func(tx *bolt.Tx) error {
			if n := tx.Bucket([]byte("ops_history")).Stats().KeyN; n != want {
				t.Fatalf("history=%d after %v", n, elapsed)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
	check(23*time.Hour, 1)
	check(25*time.Hour, 0)
	b, e := s.Pending()
	if e != nil || len(b.Items) != 2 {
		t.Fatal("pruned unconfirmed data", b, e)
	}
}
