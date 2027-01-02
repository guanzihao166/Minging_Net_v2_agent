package meter

import (
	"context"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
	"testing"
	"time"
)

type recheckClient struct{ Controller }

func (recheckClient) Lease(context.Context, wire.Lease) (wire.LeaseResult, error) {
	return wire.LeaseResult{}, nil
}

type countClose int

func (n *countClose) Close() error { *n++; return nil }

func TestRecheckBoundNames(t *testing.T) {
	tr := New(context.Background(), recheckClient{}, nil)
	s := wire.Snapshot{ValidUntil: time.Now().Add(time.Hour), Inbounds: []wire.Inbound{{ID: 1, Users: []wire.User{{ID: 1, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}}}}}
	tr.Update(s)
	defer tr.Stop()
	makeFlow := func(id string) (*flow, *countClose) {
		ctx, cancel := context.WithCancel(context.Background())
		n := new(countClose)
		f := &flow{tracker: tr, ctx: ctx, cancel: cancel, closer: n, lease: wire.Lease{ID: id, UserID: 1, InboundID: 1, Epoch: 1}}
		tr.flows[id] = f
		return f, n
	}
	udp, a := makeFlow("udp")
	tcp, b := makeFlow("tcp")
	other, c := makeFlow("other")
	packet := &meteredPacket{f: udp}
	packet.WebsiteAction("API.X.COM.", "192.0.2.1", "udp")
	tr.inspectWebsite(udp.lease, "", "other.example", "udp")
	(&meteredConn{f: tcp}).WebsiteAction("other.example", "x.com", "tls")
	other.bindWebsite("notx.com", "other.example")
	s.WebsitePolicy = &wire.WebsitePolicy{Rules: []wire.WebsiteRule{{Domain: "x.com", Action: "block"}}}
	tr.Update(s)
	if *a != 0 || *b != 1 || *c != 0 {
		t.Fatal("exact match scope")
	}
	s.WebsitePolicy = &wire.WebsitePolicy{Rules: []wire.WebsiteRule{{Domain: "x.com", Action: "block", Subdomains: true}}}
	tr.Update(s)
	tr.Update(s)
	if *a != 1 || *b != 1 || *c != 0 || len(tr.flows) != 1 {
		t.Fatal("suffix or duplicate close")
	}
	if len(tr.WebsiteBatch()) != 0 {
		t.Fatal("disabled audit produced events")
	}
	late, _ := makeFlow("late")
	if (&Flow{f: late}).BindWebsite("", "api.x.com") {
		t.Fatal("late admission after policy update")
	}
}
