package website

import (
	"net/netip"
	"strings"

	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
)

func Domain(value string) string {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if len(name) > 253 || !strings.Contains(name, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	for _, part := range strings.Split(name, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return ""
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	return name
}

// Decide checks the observed HTTP/TLS name and the explicit proxy destination.
// A permitted name must never mask a denied name supplied in another field.
func Decide(policy *wire.WebsitePolicy, observed, target string) (name, action string) {
	observed, target = Domain(observed), Domain(target)
	name, action = observed, "allow"
	if name == "" {
		name = target
	}
	if !policy.Active() || name == "" {
		return name, action
	}
	best := 0
	for _, domain := range []string{observed, target} {
		for _, r := range policy.Rules {
			if len(r.Domain) > best && (domain == r.Domain || r.Subdomains && strings.HasSuffix(domain, "."+r.Domain)) {
				best, name, action = len(r.Domain), domain, r.Action
			}
		}
	}
	return name, action
}
