package meter

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"time"

	"github.com/guanzihao166/Minging_Net_v2_agent/internal/website"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
)

func (t *Tracker) InspectWebsite(inbound, user string, source netip.Addr, observed, target, protocol string) string {
	t.mu.RLock()
	active := t.snapshot.WebsitePolicy.Active()
	t.mu.RUnlock()
	if !active {
		return "allow"
	}
	id, u, ok := t.lookup(inbound, user, source)
	if !ok {
		return "block"
	}
	return t.inspectWebsite(wire.Lease{UserID: u.ID, InboundID: id, Epoch: u.Epoch}, observed, target, protocol)
}

func (t *Tracker) inspectWebsite(lease wire.Lease, observed, target, protocol string) string {
	t.mu.RLock()
	policy := t.snapshot.WebsitePolicy
	t.mu.RUnlock()
	return t.decideWebsite(policy, lease, observed, target, protocol)
}

// bindWebsite registers both names and snapshots the policy under the same
// lock as Update. An overlapping update either sees this flow or is seen by
// this check. Per-datagram destinations must not replace the association name.
func (f *flow) bindWebsite(observed, target string) *wire.WebsitePolicy {
	observed, target = website.Domain(observed), website.Domain(target)
	t := f.tracker
	t.mu.Lock()
	f.observed, f.target = observed, target
	policy := t.snapshot.WebsitePolicy
	t.mu.Unlock()
	return policy
}

// BindWebsite rechecks after Xray admission, which may span a DNS lookup and
// controller call. Initial inspection already handled the audit and notice.
func (x *Flow) BindWebsite(observed, target string) bool {
	policy := x.f.bindWebsite(observed, target)
	_, action := website.Decide(policy, observed, target)
	return action == "allow" && x.f.ctx.Err() == nil
}

func (t *Tracker) decideWebsite(policy *wire.WebsitePolicy, lease wire.Lease, observed, target, protocol string) string {
	name, action := website.Decide(policy, observed, target)
	if action == "page" && protocol != "http" && protocol != "tls" {
		action = "block"
	}
	if policy == nil || !policy.AuditEnabled || name == "" {
		return action
	}
	now := time.Now().Unix()
	digest := sha256.Sum256(fmt.Appendf(nil, "%d:%d:%d:%d:%s:%s", lease.UserID, lease.InboundID, lease.Epoch, now/60, name, action))
	key := hex.EncodeToString(digest[:16])
	t.websiteMu.Lock()
	defer t.websiteMu.Unlock()
	if _, exists := t.websiteEvents[key]; !exists && len(t.websiteEvents) < 4096 {
		t.websiteEvents[key] = wire.WebsiteEvent{Key: key, UserID: lease.UserID, InboundID: lease.InboundID, Epoch: lease.Epoch, Domain: name, Action: action, At: now}
	}
	return action
}

// WebsiteBatch retains events until a successful acknowledgement. Stable minute
// keys also deduplicate subsequent observations after an earlier acknowledgement.
func (t *Tracker) WebsiteBatch() []wire.WebsiteEvent {
	t.websiteMu.Lock()
	defer t.websiteMu.Unlock()
	events := make([]wire.WebsiteEvent, 0, min(256, len(t.websiteEvents)))
	now := time.Now().Unix()
	for key, event := range t.websiteEvents {
		if now-event.At >= 23*60*60 || event.At > now+30 {
			delete(t.websiteEvents, key)
		} else if len(events) < cap(events) {
			events = append(events, event)
		}
	}
	return events
}

func (t *Tracker) AckWebsiteBatch(events []wire.WebsiteEvent) {
	t.websiteMu.Lock()
	defer t.websiteMu.Unlock()
	for _, event := range events {
		delete(t.websiteEvents, event.Key)
	}
}

func (t *Tracker) WebsitePage() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if p := t.snapshot.WebsitePolicy; p != nil {
		return p.PageHTML
	}
	return ""
}

func (c *meteredConn) WebsitePage() string { return c.f.tracker.WebsitePage() }

func (c *meteredConn) WebsiteAction(observed, target, protocol string) string {
	return c.f.tracker.decideWebsite(c.f.bindWebsite(observed, target), c.f.lease, observed, target, protocol)
}

func (c *meteredPacket) WebsiteAction(observed, target, protocol string) string {
	return c.f.tracker.decideWebsite(c.f.bindWebsite(observed, target), c.f.lease, observed, target, protocol)
}
