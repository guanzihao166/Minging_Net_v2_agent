package media

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func snapshot(at time.Time, families ...int) Report {
	report := Report{CheckedAt: at}
	for _, f := range families {
		for _, c := range checks {
			report.Results = append(report.Results, Result{ID: c.ID, Family: f, Status: "unknown", Reason: "parse"})
		}
	}
	return report
}

func TestSnapshotBoundary(t *testing.T) {
	now := time.Now()
	for _, f := range [][]int{{4}, {4, 6}} {
		r := snapshot(now.Add(-time.Hour+time.Second), f...)
		if !reusable(r, now) || reusable(r, now.Add(time.Second)) || reusable(r, now.Add(-time.Hour)) {
			t.Fatal("incorrect TTL", f)
		}
		r.Results[1] = r.Results[0]
		if reusable(r, now) {
			t.Fatal("duplicate", f)
		}
	}
	r := snapshot(now, 4, 6)
	r.Results = r.Results[:len(r.Results)-1]
	if reusable(r, now) {
		t.Fatal("incomplete IPv6")
	}
	if reusable(snapshot(now, 6), now) {
		t.Fatal("missing IPv4")
	}
}

type timedUploader struct {
	deliveries []time.Time
	checked    []time.Time
}

func (u *timedUploader) Do(_ context.Context, m, path string, body, _ any) error {
	if m != "POST" || path != "/api/agent/media" {
		panic("unexpected upload target")
	}
	u.deliveries = append(u.deliveries, time.Now())
	u.checked = append(u.checked, body.(Report).CheckedAt)
	if len(u.deliveries) == 1 {
		return errors.New("simulated failure")
	}
	return nil
}

func TestHourlyRetryAndRestart(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		up := new(timedUploader)
		var probes []time.Time
		active := false
		observe := func(ctx context.Context) Report {
			probes = append(probes, time.Now())
			return snapshot(time.Now().UTC(), 4, 6)
		}
		start := func() context.CancelFunc {
			ctx, stop := context.WithCancel(t.Context())
			go run(ctx, up, dir, 7, func() bool { return active }, observe)
			synctest.Wait()
			return stop
		}
		advance := func(d time.Duration) { time.Sleep(d); synctest.Wait() }
		stop := start()
		defer stop()
		if len(probes) != 0 {
			t.Fatal("probe before ready")
		}
		active = true
		advance(time.Minute)
		advance(time.Minute)
		if len(probes) != 1 || len(up.checked) != 2 || !up.checked[0].Equal(up.checked[1]) || up.deliveries[1].Sub(up.deliveries[0]) != time.Minute {
			t.Fatal("retry did not reuse snapshot", probes, up)
		}
		advance(20 * time.Minute)
		stop()
		synctest.Wait()
		stop = start()
		defer stop()
		if len(probes) != 1 || len(up.checked) != 3 || !up.checked[2].Equal(probes[0]) {
			t.Fatal("restart replay", probes, up)
		}
		advance(39*time.Minute - time.Second)
		if len(probes) != 1 {
			t.Fatal("early probe")
		}
		advance(time.Second)
		advance(time.Hour)
		if len(probes) != 3 || len(up.checked) != 5 || probes[1].Sub(probes[0]) != time.Hour || probes[2].Sub(probes[1]) != time.Hour {
			t.Fatal("schedule", probes, up)
		}
	})
}
