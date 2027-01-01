package media

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCompleteCatalog(t *testing.T) {
	seen := map[string]bool{}
	if len(checks) != 180 {
		t.Fatal(len(checks))
	}
	for _, c := range checks {
		u, err := url.Parse(c.URL)
		if err != nil || (!destination(u) && c.Kind != "retired" && c.Kind != "invalid") || seen[c.ID] || c.ID == "" || c.Kind == "" {
			t.Fatal("invalid spec", c.ID)
		}
		seen[c.ID] = true
	}
	for _, ip := range []string{"127.0.0.1", "::1", "fe80::1", "169.254.169.254", "10.0.1.2", "::ffff:192.168.0.1", "100.64.0.1"} {
		if public(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
}
func TestSignals(t *testing.T) {
	byID := map[string]check{}
	for _, c := range checks {
		byID[c.ID] = c
	}
	for _, tc := range []struct {
		id               string
		status           int
		text, want, code string
	}{
		{"Netflix", 200, `<meta property="og:video">`, "yes", ""},
		{"Netflix", 200, `netflix.reactContext={"requestCountry":{"id":"US"}}`, "partial", "US"},
		{"DisneyPlus", 200, `{"inSupportedLocation":true,"countryCode":"sg"}`, "yes", "SG"},
		{"DisneyPlus", 200, "<html>welcome</html>", "unknown", ""},
		{"DisneyPlus", 403, "forbidden-location", "no", ""},
		{"SlingTV", 200, `{"country":"us","ip_restricted":true}`, "no", "US"},
		{"YouTube_Premium", 200, `{"countryCode":"hk"}`, "yes", "HK"},
		{"ChatGPT", 0, "", "network", ""},
		{"BGlobalTH", 200, `{"errorcode":0}`, "unknown", ""},
		{"BGlobalVN", 200, `{"code":0}`, "yes", ""},
		{"BilibiliAnimeNew", 200, `{"country_code":886}`, "yes", "TW"},
		{"Steam", 200, `<meta itemprop="priceCurrency" content="USD">`, "info", "USD"},
		{"BBCiPLAYER", 403, "geolocation", "no", ""},
		{"Claude", 200, "<title>Just a moment</title>Claude", "unknown", ""},
		{"unext", 200, `{"resultStatus":467}`, "no", ""},
		{"AbemaTV_IPTest", 200, `{"isoCountryCode":"JP"}`, "yes", "JP"},
		{"TataPlay", 429, "", "unknown", ""},
	} {
		r := runDetector(byID[tc.id], func(_, _, stage string) sample { return sample{status: tc.status, text: tc.text, stage: stage} })
		status, code := r.Status, r.Code
		if status != tc.want || code != tc.code {
			t.Errorf("%s got %s/%s", tc.id, status, code)
		}
	}
}

type fakeTransport struct{ requests atomic.Int32 }

func (f *fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.requests.Add(1)
	_, ct := postBody(r.URL.String())
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || (r.Method != "GET" && r.Method != "HEAD" && (r.Method != "POST" || ct == "")) {
		panic("unexpected request")
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("private page content")), Request: r}, nil
}
func TestBatch(t *testing.T) {
	ft := &fakeTransport{}
	r := collect(context.Background(), []int{4, 6}, func(int) *http.Client { return &http.Client{Transport: ft} })
	raw, _ := json.Marshal(r)
	if len(r.Results) != 360 || ft.requests.Load() < 330 || strings.Contains(string(raw), "private page") || len(raw) > 65536 {
		t.Fatal("incomplete report")
	}
	for i, v := range r.Results {
		if v.ID != checks[i%180].ID || v.Family != 4+2*(i/180) {
			t.Fatal(v)
		}
	}
}

type capture struct {
	cancel context.CancelFunc
	got    Report
}

func (f *capture) Do(_ context.Context, m, path string, value, out any) error {
	if m != "POST" || path != "/api/agent/media" {
		panic("bad endpoint")
	}
	f.got = value.(Report)
	f.cancel()
	return nil
}
func TestIgnorePreviousDetectorSnapshot(t *testing.T) {
	dir := t.TempDir()
	old := snapshot(time.Now().UTC().Add(-time.Minute), 4)
	if err := save(dir+"/media-v9-7.json", old); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	f := &capture{cancel: cancel}
	observed := 0
	run(ctx, f, dir, 7, func() bool { return true }, func(context.Context) Report {
		observed++
		return snapshot(time.Now().UTC(), 4, 6)
	})
	if observed != 1 || !f.got.CheckedAt.After(old.CheckedAt) || len(f.got.Results) != 2*len(checks) {
		t.Fatal("v9 snapshot replayed after detector upgrade")
	}
}
func TestCacheReplay(t *testing.T) {
	dir := t.TempDir()
	old := snapshot(time.Now().UTC(), 4)
	if err := save(dir+"/media-v10-7.json", old); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &capture{cancel: cancel}
	Run(ctx, f, dir, 7, func() bool { return true })
	if !f.got.CheckedAt.Equal(old.CheckedAt) {
		t.Fatal("fresh cache not used")
	}
}

type statusOnlyTransport struct {
	t      *testing.T
	closed bool
}

func (tr *statusOnlyTransport) Read([]byte) (int, error) {
	tr.t.Fatal("manifest body was read")
	return 0, io.EOF
}
func (tr *statusOnlyTransport) Close() error { tr.closed = true; return nil }
func (tr *statusOnlyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "GET" {
		tr.t.Fatal("want GET, got", r.Method)
	}
	return &http.Response{StatusCode: 200, Body: tr, Request: r}, nil
}
func TestManifestGetStatusOnly(t *testing.T) {
	n := 0
	for _, c := range checks {
		switch c.ID {
		case "HoyTV", "SkyGONZ", "ThreeNow", "StarhubTVPlus", "beIN_Sports":
			n++
			tr := &statusOnlyTransport{t: t}
			got := probe(context.Background(), &http.Client{Transport: tr}, c, 4)
			if !tr.closed || got.Status != "page" || got.HTTP != 200 || got.Stage != "page" {
				t.Fatal(c.ID, got, tr.closed)
			}
		}
	}
	if n != 5 {
		t.Fatal(n)
	}
}
