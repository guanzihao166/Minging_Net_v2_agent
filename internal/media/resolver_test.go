package media

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

func TestIPv6DNSDiagnostic(t *testing.T) {
	negative := &net.DNSError{IsNotFound: true}
	for _, tc := range []struct {
		name   string
		family int
		err    error
		a      string
		want   string
		count  int
	}{
		{"A only", 6, negative, "1.1.1.1", "no_aaaa", 2},
		{"no records", 6, negative, "", "dns", 2},
		{"private", 6, negative, "192.168.1.2", "dns", 2},
		{"synthetic", 6, negative, "198.18.2.2", "dns", 2},
		{"transient", 6, &net.DNSError{IsTemporary: true}, "", "dns", 1},
		{"timeout", 6, &net.DNSError{IsTimeout: true, IsNotFound: true}, "", "timeout", 1},
		{"IPv4 failure", 4, negative, "", "dns", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := 0
			addrs, err := resolve(context.Background(), tc.family, "media.example", func(_ context.Context, network, host string) ([]netip.Addr, error) {
				count++
				if host != "media.example" {
					t.Fatal(host)
				}
				if count == 1 {
					if network != fmt.Sprintf("ip%d", tc.family) {
						t.Fatal(network)
					}
					return nil, tc.err
				}
				if network != "ip4" {
					t.Fatal(network)
				}
				if tc.a == "" {
					return nil, negative
				}
				return []netip.Addr{netip.MustParseAddr(tc.a)}, nil
			})
			if len(addrs) != 0 || count != tc.count || networkReason(fmt.Errorf("dial: %w", err)) != tc.want {
				t.Fatal(count, err, tc.want)
			}
		})
	}
}
