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
	stopAt     int
	stop       context.CancelFunc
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
	if len(u.deliveries) == u.stopAt {
		u.stop()
	}
	return nil
}

func TestHourlyRetryAndRestart(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		// The scheduler and recorder run on this goroutine. The virtual clock
		// advances when pause blocks, not by racing a test goroutine.
		start := time.Now()
		up := new(timedUploader)
		var probes []time.Time
		observe := func(ctx context.Context) Report {
			probes = append(probes, time.Now())
			return snapshot(time.Now().UTC(), 4, 6)
		}
		session := func(stopAt int) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Hour)
			defer cancel()
			up.stopAt, up.stop = stopAt, cancel
			run(ctx, up, dir, 7, func() bool { return time.Since(start) >= time.Minute }, observe)
			if len(up.checked) != stopAt {
				t.Fatal("upload count", len(up.checked), stopAt)
			}
		}
		session(2)
		if len(probes) != 1 || probes[0].Sub(start) != time.Minute || !up.checked[0].Equal(up.checked[1]) || up.deliveries[1].Sub(up.deliveries[0]) != time.Minute {
			t.Fatal("readiness or retry", probes, up.checked)
		}
		time.Sleep(20 * time.Minute)
		restart := time.Now()
		session(5)
		if !up.deliveries[2].Equal(restart) || !up.checked[2].Equal(probes[0]) {
			t.Fatal("restart replay", probes, up.checked)
		}
		if len(probes) != 3 || probes[1].Sub(probes[0]) != time.Hour || probes[2].Sub(probes[1]) != time.Hour || !up.checked[3].Equal(probes[1]) || !up.checked[4].Equal(probes[2]) {
			t.Fatal("schedule", probes, up.checked)
		}
	})
}
