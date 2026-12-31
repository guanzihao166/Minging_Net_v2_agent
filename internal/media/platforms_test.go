package media

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestPathsAndDiagnostics(t *testing.T) {
	ids := map[string]check{}
	for _, c := range checks {
		ids[c.ID] = c
	}
	ok := func(text string) sample { return sample{status: 200, text: text} }
	for _, tc := range []struct {
		id                 string
		data               []sample
		status, cc, reason string
	}{
		{"Netflix", []sample{ok(`netflix.reactContext={"requestCountry":{"id":"US"},"models":{"geo":{"data":{"requestCountry":{"id":"HK"}}}}};`), ok("og:video")}, "yes", "HK", "signal"},
		{"Netflix", []sample{ok("og:video"), {reason: "timeout"}}, "network", "", "timeout"},
		{"DisneyPlus", []sample{ok(`{"countryCode":"DE","inSupportedLocation":false}`)}, "partial", "DE", "soon"},
		{"DisneyPlus", []sample{ok(`window.langRegionRedirectProps = {"location":"HK","countriesConfig":{"HK":{"marketing":{"regionLanguages":["en-hk"]}}}};`)}, "yes", "HK", "signal"},
		{"DisneyPlus", []sample{{status: 200, path: "/preview/unavailable", text: `{"countryCode":"JP","inSupportedLocation":false}`}}, "yes", "JP", "signal"},
		{"HBOMax", []sample{{status: 200, header: http.Header{"Set-Cookie": {"countryCode=HK; path=/"}}, text: `{"countryCode":"AX","availableLocales":["us/en","hk/zh"]}`}}, "yes", "HK", "signal"},
		{"HBOMax", []sample{ok(`{"countryCode":"US","availableLocales":["us/en"]}`)}, "unknown", "", "parse"},
		{"HBOMax", []sample{ok(`{"currentLocationTerritory":"DE","isVPN":true}`)}, "no", "DE", "proxy"},
		{"ChatGPT", []sample{{status: 302, redirected: true}, {status: 403, text: `{"cf_details":"(1)"}`}, ok("loc=SG\n")}, "partial", "SG", "web_only"},
		{"ChatGPT", []sample{{status: 200}, {status: 403, text: "unsupported_country_region_territory"}}, "no", "", "region"},
		{"ChatGPT", []sample{{status: 302, redirected: true}, ok("{}"), ok("loc=GB\n")}, "yes", "GB", "signal"},
		{"YouTube_Premium", []sample{ok("www.google.cn Start trial")}, "no", "CN", "region"},
		{"YouTube_Premium", []sample{ok(strings.Repeat(" ", 500000) + "purchaseButtonOverride")}, "yes", "", "signal"},
		{"Gemini_location", []sample{ok(")]}'\n42\n" + `[["wrb.fr","K4WWud","[[\"Hong Kong\",\"SOURCE_IP\"]]"]]`)}, "info", "HK", "location"},
		{"Gemini_location", []sample{ok(`[["wrb.fr","K4WWud","[[\"\",\"SOURCE_IP\"]]"]]`)}, "unknown", "", "parse"},
		{"Gemini_location", []sample{ok(`[["wrb.fr","K4WWud","[[\"Los Angeles, California, United States\",\"SOURCE_IP\"]]"]]`)}, "info", "US", "location"},
		{"Gemini_location", []sample{ok(`[["wrb.fr","K4WWud","[[\"San Francisco, CA\",\"SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS\"]]"]]`)}, "info", "", "locality"},
		{"ChatGPT", []sample{{status: 200}, {status: 403, text: "denied"}}, "no", "", "blocked"},
		{"ChatGPT", []sample{{status: 302, redirected: true}, {status: 403, text: "denied"}, ok("loc=US")}, "partial", "US", "app_blocked"},
		{"ChatGPT", []sample{{status: 302, redirected: true}, {status: 403, text: `{"cf_details":{"detail":"(2)"}}`}, ok("loc=US")}, "partial", "US", "web_only"},
		{"Tiktok", []sample{ok(""), {status: 302, location: "www.tiktok.com/hk/about"}}, "page", "", "route"},
		{"Tiktok", []sample{{status: 200, path: "/hk/about?lang=en"}, {status: 302, location: "www.tiktok.com/hk/about"}}, "page", "", "route"},
		{"Tiktok", []sample{{status: 200, path: "/hk/about"}, {status: 302, location: "www.tiktok.com/hk/about"}}, "no", "", "region"},
		{"Tiktok", []sample{{status: 200, path: "/status?lang=en"}, ok("{\"data\":{\"store_region\":\"cn\"}}")}, "partial", "CN", "douyin"},
		{"Tiktok", []sample{ok(""), ok("{}")}, "unknown", "", "parse"},
		{"Eurosport", []sample{{status: 403, header: http.Header{"Set-Cookie": {"eurosport_country_code=HK; Path=/"}}}}, "info", "HK", "location"},
		{"Eurosport", []sample{{status: 403, header: http.Header{"Set-Cookie": {"eurosport_country_code=bad; Path=/"}}}}, "unknown", "", "blocked"},
		{"Eurosport", []sample{{status: 429, header: http.Header{"Set-Cookie": {"eurosport_country_code=HK; Path=/"}}}}, "unknown", "", "rate_limit"},
		{"StarhubTVPlus", []sample{{status: 404}}, "no", "", "http_rule"},
		{"StarhubTVPlus", []sample{{status: 503}}, "unknown", "", "http"},
		{"Tiktok", []sample{ok(""), {status: 302, location: "other.example/hk/about"}}, "unknown", "", "redirect"},
		{"FranceTV", []sample{ok(`{"reponse":{"geo_info":{"country_code":"FR"}}}`)}, "yes", "FR", "signal"},
		{"KKTV", []sample{ok(`{"data":{"country":"HK"}}`)}, "no", "HK", "region"},
		{"SBSonDemand", []sample{ok(`{"get":{"response":{"country_code":"AU"}}}`)}, "yes", "AU", "signal"},
		{"FOD", []sample{ok(`<RESULT><FLAG TYPE="false" /></RESULT>`)}, "no", "", "region"},
		{"FOD", []sample{ok(`<RESULT><FLAG TYPE="true" /></RESULT>`)}, "yes", "JP", "signal"},
		{"KBSAmerican", []sample{ok(`var ipck = JSON.parse('{\"ret\":\"ok\", \"American\":true, \"Domestic\":false}');`)}, "yes", "", "signal"},
		{"Molotov", []sample{ok(`{"is_france":false}`)}, "no", "", "region"},
		{"NHKPlus", []sample{ok(`{"country_code":"other"}`)}, "no", "", "region"},
		{"iQYI_Region", []sample{{status: 200, header: http.Header{"Set-Cookie": {"mod=intl; Path=/"}, "X-Custom-Client-Ip": {"example:jp"}}}}, "no", "JP", "region"},
		{"Copilot", []sample{ok(""), ok(`{"chats":[],"result":{}}`)}, "no", "", "refused"},
		{"Dazn", []sample{{status: 403, text: "<html>unavailable</html>"}}, "unknown", "", "blocked"},
		{"Google", []sample{{status: 404}}, "invalid", "", "endpoint"},
		{"Dazn", []sample{ok(`{"Region":{"isAllowed":false,"GeolocatedCountry":"HK"},"isAllowed":true}`)}, "no", "HK", "region"},
		{"Copilot", []sample{ok(`RevIpCC:"jp"`), ok(`{"result":{"value":"Success"}}`)}, "yes", "JP", "signal"},
		{"Claude", []sample{{status: 403, text: "<title>Just a moment</title>"}}, "unknown", "", "challenge"},
		{"BGlobalTH", []sample{ok(`{"nested":{"code":0}}`)}, "unknown", "", "parse"},
		{"Salto", nil, "retired", "", "retired"},
		{"ATTNOW", nil, "invalid", "", "invalid"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			r := runDetector(ids[tc.id], func(_, _, stage string) sample {
				if len(tc.data) == 0 {
					t.Fatal("unexpected request")
				}
				s := tc.data[0]
				tc.data = tc.data[1:]
				s.stage = stage
				return s
			})
			if len(tc.data) != 0 || r.Status != tc.status || r.Code != tc.cc || r.Reason != tc.reason {
				t.Fatalf("%+v", r)
			}
		})
	}
}
func TestCatalogNetworkFailure(t *testing.T) {
	var results []Result
	for _, c := range checks {
		if c.Kind == "retired" || c.Kind == "invalid" {
			continue
		}
		r := runDetector(c, func(_, _, stage string) sample {
			return sample{stage: stage, reason: networkReason(context.DeadlineExceeded)}
		})
		if r.Status != "network" || r.Reason != "timeout" {
			t.Fatal(c.ID, r)
		}
		for _, family := range []int{4, 6} {
			results = append(results, Result{ID: c.ID, Family: family, Status: "unknown", Stage: "territory", Reason: "no_redirect", Code: "USD", HTTP: 403})
		}
	}
	raw, _ := json.Marshal(Report{Results: results})
	if len(raw) > 60<<10 {
		t.Fatal("report budget", len(raw))
	}
}
