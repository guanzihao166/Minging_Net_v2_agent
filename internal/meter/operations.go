package meter

import (
	"errors"
	"fmt"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/control"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
	"sort"
	"time"
)

func keyOf(l wire.Lease) string { return fmt.Sprintf("%d:%d:%d", l.InboundID, l.UserID, l.Epoch) }
func (t *Tracker) markDenial(l wire.Lease, err error) {
	var remote control.Error
	if errors.As(err, &remote) && remote.Status == 401 {
		t.mu.Lock()
		t.blocked.Store(true)
		if t.store.Denial("controller", true) != nil {
			t.failed.Store(true)
		}
		t.mu.Unlock()
		t.store.Event("denied", "主控拒绝节点身份，暂停接入")
		return
	}
	if remote.Status == 403 {
		t.mu.Lock()
		k := offlineSubject{l.InboundID, l.UserID, l.Epoch}
		if !t.denied[k] {
			t.denied[k] = true
			if t.store.Denial(keyOf(l), true) != nil {
				t.failed.Store(true)
			}
			t.store.Event("denied", "主控明确拒绝授权，不使用离线缓存")
		}
		t.mu.Unlock()
	}
}
func (t *Tracker) ControlFailure(err error) {
	if control.Unavailable(err) {
		t.noteOutage()
		return
	}
	var remote control.Error
	if errors.As(err, &remote) && remote.Status == 429 {
		return
	}
	t.mu.Lock()
	if !t.blocked.Swap(true) {
		if t.store.Denial("controller", true) != nil {
			t.failed.Store(true)
		}
		t.store.Event("denied", "主控身份或配置校验失败，暂停接入")
	}
	t.mu.Unlock()
	t.CloseInbound(0)
}
func (t *Tracker) restoreLocked() {
	t.blocked.Store(t.store.Denied("controller"))
	for k := range t.allowances {
		if t.store.Denied(keyOf(wire.Lease{InboundID: k.inbound, UserID: k.user, Epoch: k.epoch})) {
			t.denied[k] = true
		}
	}
}
func (t *Tracker) Offline() bool { return t.outage.Load() && !t.blocked.Load() }
func (f *flow) canContinue() bool {
	t := f.tracker
	t.mu.RLock()
	defer t.mu.RUnlock()
	k := offlineSubject{f.lease.InboundID, f.lease.UserID, f.lease.Epoch}
	_, ok := t.allowances[k]
	return ok && !t.denied[k] && t.until.After(time.Now())
}
func (t *Tracker) Disconnect(id string) bool {
	t.mu.RLock()
	f := t.flows[id]
	t.mu.RUnlock()
	if f == nil {
		return false
	}
	f.close()
	t.store.Event("disconnect", "管理员断开一条连接")
	return true
}

type Connection struct {
	ID       string    `json:"id"`
	User     int64     `json:"user"`
	Epoch    int64     `json:"epoch"`
	Inbound  int64     `json:"inbound"`
	IP       string    `json:"ip"`
	Started  time.Time `json:"started"`
	Upload   int64     `json:"upload"`
	Download int64     `json:"download"`
	BPS      int64     `json:"bps"`
}

func (t *Tracker) Active() []Connection {
	t.mu.RLock()
	defer t.mu.RUnlock()
	now := time.Now()
	rows := make([]Connection, 0, len(t.flows))
	for _, f := range t.flows {
		up, down := f.uploaded.Load(), f.downloaded.Load()
		f.sampleMu.Lock()
		if f.sampleAt.IsZero() {
			f.sampleAt = f.started
		}
		if dt := now.Sub(f.sampleAt); dt >= time.Second {
			f.bps = int64(float64(up+down-f.sampleBytes) / dt.Seconds())
			f.sampleAt, f.sampleBytes = now, up+down
		}
		rows = append(rows, Connection{f.lease.ID, f.lease.UserID, f.lease.Epoch, f.lease.InboundID, f.lease.SourceIP, f.started, up, down, f.bps})
		f.sampleMu.Unlock()
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Started.After(rows[j].Started) })
	return rows
}
