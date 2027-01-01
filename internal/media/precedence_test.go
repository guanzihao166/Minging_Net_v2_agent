package media

import (
	"net/http"
	"testing"
)

// Conflicting fields must be resolved in platform order. A syntactically
// valid early market hint is not necessarily the viewer's market.
func TestPrioritySignals(t *testing.T) {
	catalog := map[string]check{}
	for _, c := range checks {
		catalog[c.ID] = c
	}
	trace := sample{status: 200, text: "loc=SG\n"}
	redirected := sample{status: 302, location: "/home", redirected: true}
	for _, tc := range []struct {
		label, id            string
		inputs               []sample
		status, code, reason string
	}{
		{"last country", "YouTube_Premium", []sample{{status: 200, text: `{"offer":{"countryCode":"US"},"countryCode":"jp"}`}}, "yes", "JP", "signal"},
		{"quoted over unrelated sibling", "YouTube_Premium", []sample{{status: 200, text: `{"countryCode":"JP","mycountryCode":"US"}`}}, "yes", "JP", "signal"},
		{"actual landing host", "YouTube_Premium", []sample{{status: 302, location: "www.google.cn"}}, "no", "CN", "region"},
		{"unrelated host", "YouTube_Premium", []sample{{status: 302, location: "www.google.cn.invalid/"}}, "unknown", "", "redirect"},
		{"territory over home", "HBOMax", []sample{{status: 200, header: http.Header{"Set-Cookie": {"countryCode=US; Path=/"}}, text: `{"homeMarket":"US","currentLocationTerritory":"jp","availableLocales":["us/en","hk/zh","jp/ja"]}`}}, "yes", "JP", "signal"},
		{"region before VPN", "HBOMax", []sample{{status: 200, text: `{"currentLocationTerritory":"JP","availableLocales":["us/en","hk/en","gb/en","kr/ko","de/de","br/pt","it/it","fr/fr","ca/en","tw/zh"],"isVPN":true}`}}, "no", "JP", "region"},
		{"VPN with supported region", "HBOMax", []sample{{status: 200, text: `{"currentLocationTerritory":"US","availableLocales":["us/en"],"isVPN":true}`}}, "no", "US", "proxy"},
		{"paired fields over marketing country", "DisneyPlus", []sample{{status: 200, text: `{"promo":{"countryCode":"GB"},"location":{"countryCode":"JP","inSupportedLocation":false}}`, path: "/preview/unavailable"}}, "yes", "JP", "signal"},
		{"support false must pair to region", "DisneyPlus", []sample{{status: 200, text: `{"promo":{"countryCode":"US"},"config":{"inSupportedLocation":false}}`}}, "unknown", "", "parse"},
		{"web redirects app refuses", "ChatGPT", []sample{redirected, {status: 403, text: "blocked_why_headline"}, trace}, "partial", "SG", "app_blocked"},
		{"web redirects mobile region", "ChatGPT", []sample{redirected, {status: 403, text: "unsupported_country_region_territory"}, trace}, "partial", "SG", "app_blocked"},
		{"redirect prioritizes ISP", "ChatGPT", []sample{redirected, {status: 403, text: `{"cf_details":"(1)","reason":"blocked_why_headline"}`}, trace}, "partial", "SG", "web_only"},
		{"no redirect prioritizes mobile", "ChatGPT", []sample{{status: 200}, {status: 403, text: `{"cf_details":"(1)","reason":"blocked_why_headline"}`}}, "no", "", "blocked"},
		{"ignore non redirects", "ChatGPT", []sample{{status: 200, location: "/resource"}, {status: 200, text: "{}"}}, "no", "", "no_redirect"},
		{"ignore other RPC", "Gemini_location", []sample{{status: 200, text: `[["wrb.fr","OTHER","[[\"Japan\",\"SOURCE_IP\"]]"],["wrb.fr","K4WWud","[[\"Hong Kong\",\"SOURCE_IP\"]]"]]`}}, "info", "HK", "location"},
		{"two confirmed negatives", "Netflix", []sample{{status: 200, text: "netflix.reactContext={}"}, {status: 200, text: "netflix.reactContext={}", truncated: true}}, "unknown", "", "truncated"},
		{"second title available", "Netflix", []sample{{status: 404}, {status: 200, text: "og:video"}}, "yes", "", "signal"},
		{"first title available", "Netflix", []sample{{status: 200, text: "og:video"}, {status: 404}}, "yes", "", "signal"},
		{"404 cannot prove originals", "Netflix", []sample{{status: 404, text: "og:video"}, {status: 200, text: "netflix.reactContext={}"}}, "unknown", "", "endpoint"},
		{"network failure still wins", "Netflix", []sample{{status: 404}, {reason: "timeout"}}, "network", "", "timeout"},
		{"challenge still wins", "Netflix", []sample{{status: 200, text: "og:video"}, {status: 404, text: "<title>Just a moment</title>"}}, "unknown", "", "challenge"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			r := runDetector(catalog[tc.id], func(_, _, stage string) sample {
				if len(tc.inputs) == 0 {
					t.Fatal("extra request " + stage)
				}
				s := tc.inputs[0]
				tc.inputs = tc.inputs[1:]
				s.stage = stage
				return s
			})
			if len(tc.inputs) != 0 || r.Status != tc.status || r.Code != tc.code || r.Reason != tc.reason {
				t.Fatalf("got %+v, remaining=%d, want %s/%s/%s", r, len(tc.inputs), tc.status, tc.code, tc.reason)
			}
		})
	}
}
