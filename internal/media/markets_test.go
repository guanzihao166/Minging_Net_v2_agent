package media

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestMarketRules(t *testing.T) {
	catalog := map[string]check{}
	for _, c := range checks {
		catalog[c.ID] = c
	}
	for _, tc := range []struct {
		id                   string
		inputs               []sample
		status, reason, code string
	}{
		{"Viaplay", []sample{{status: 301, location: "checkout.viaplay.se"}, {status: 302, location: "/region-blocked"}}, "no", "region", ""},
		{"Viaplay", []sample{{status: 301, location: "checkout.viaplay.se.invalid"}}, "unknown", "redirect", ""},
		{"Viaplay", []sample{{status: 200}, {status: 302, location: "viaplay.com/no/"}}, "yes", "route", "NO"},
		{"SkyShowTime", []sample{{status: 302, location: "www.skyshowtime.com/pl"}}, "yes", "route", "PL"},
		{"SkyShowTime", []sample{{status: 302, location: "www.skyshowtime.com/where-can-i-stream"}}, "no", "region", ""},
		{"TubiTV", []sample{{status: 200, host: "gdpr.tubi.tv"}}, "no", "region", ""},
		{"CoupangPlay", []sample{{status: 302, location: "/not-available"}}, "no", "region", ""},
		{"CanalPlus", []sample{{status: 302, location: "www.canalplus.com/othercountry/"}}, "no", "region", ""},
		{"NFLPlus", []sample{{status: 302, location: "www.dazn.com/nfl"}}, "page", "moved", ""},
		{"NFLPlus", []sample{{status: 302, location: "nflgamepass.com/"}}, "no", "region", ""},
		{"HuluJP", []sample{{status: 403}}, "no", "refused", ""},
		{"Sky_CH", []sample{{status: 200, text: "<html>Welcome</html>", truncated: true}}, "page", "reachable", ""},
		{"YouTube_CDN", []sample{{status: 200, text: "client => nchkga-as"}}, "info", "location", "HKG"},
		{"YouTube_CDN", []sample{{status: 200, text: "client => isp-sin12s04"}}, "info", "location", "SIN"},
		{"Crave", []sample{{status: 404, text: `{"Message":"Object not found or expired"}`}}, "invalid", "endpoint", ""},
		{"Crave", []sample{{status: 403, text: "Geo Constraint Restrictions"}}, "no", "region", ""},
		{"Crave", []sample{{status: 200, text: "<MPD><Period/></MPD>"}}, "yes", "signal", ""},
		{"Crave", []sample{{status: 200, text: "<html>not a manifest</html>"}}, "unknown", "parse", ""},
		{"ClipTV", []sample{{status: 200, text: "Sorry, this video is not available in your country."}}, "no", "region", ""},
		{"Lemino", []sample{{status: 400, text: `{"result_code":"WEBW300100"}`}}, "yes", "signal", ""},
		{"Lemino", []sample{{status: 400, text: `{"result_code":"other"}`}}, "unknown", "http", ""},
		{"iQYI_Region", []sample{{status: 200, header: map[string][]string{"Set-Cookie": {"mod=tw_zh; Path=/"}}}}, "yes", "signal", "TW"},
		{"DirecTVGO", []sample{{status: 404, path: "/co/registrarse"}}, "info", "endpoint", "CO"},
		{"DirecTVGO", []sample{{status: 404, path: "/registrarse"}}, "unknown", "endpoint", ""},
		{"meWATCH", []sample{{status: 400, text: `{"message":"Request failed validation."}`}}, "invalid", "endpoint", ""},
		{"meWATCH", []sample{{status: 400, text: `{"message":"a location that is not permitted"}`}}, "no", "region", ""},
		{"meWATCH", []sample{{status: 400, text: "bad request"}}, "unknown", "http", ""},
		{"MathsSpot", []sample{{status: 200, text: "<title>Play Online Games for Free | now.gg Mobile Cloud</title>"}}, "page", "moved", ""},
		{"TVer", []sample{{status: 200, text: `<html>TVer<script id="__NEXT_DATA__">"tver.jp"</script></html>`}}, "page", "public", ""},
		{"KPlus", nil, "retired", "retired", ""},
		{"NaverTV", nil, "retired", "retired", ""},
		{"NowE", nil, "invalid", "invalid", ""},
		{"mora", []sample{{status: 500}}, "no", "http_rule", ""},
		{"BeinConnect", []sample{{status: 500}}, "page", "http_rule", ""},
		{"MYTV", []sample{{status: 200, text: `{"result":500}`}}, "unknown", "service_error", ""},
		{"ViuTV", []sample{{status: 200, text: `{"responseCode":"GEO_CHECK_FAIL"}`}}, "no", "region", ""},
		{"wowow", []sample{{status: 403, text: `{"error":{"code":2055}}`}}, "no", "region", ""},
		{"wowow", []sample{{status: 401, text: `{"error":{"code":2041}}`}}, "yes", "signal", ""},
		{"HotStar", []sample{{status: 401}, {status: 200, header: map[string][]string{"Set-Cookie": {"geo=HK; Path=/"}}}, {status: 200, path: "/"}}, "no", "region", "HK"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			r := runDetector(catalog[tc.id], func(method, target, stage string) sample {
				if len(tc.inputs) == 0 {
					t.Fatal("unexpected call")
				}
				if method == "POST" {
					if _, ct := postBody(target); ct == "" {
						t.Fatal("POST not fixed")
					}
				}
				v := tc.inputs[0]
				tc.inputs = tc.inputs[1:]
				v.stage = stage
				return v
			})
			if len(tc.inputs) != 0 || r.Status != tc.status || r.Reason != tc.reason || r.Code != tc.code {
				t.Fatal(r)
			}
		})
	}
}

func TestPageCoverage(t *testing.T) {
	for _, c := range checks {
		if c.Kind != "page" || c.ID == "Viaplay" {
			continue
		}
		s := sample{status: 200, path: "/us/", text: "<html>18歳</html>"}
		if c.ID == "ClipTV" {
			s.text = "<html>Clip TV</html>"
		}
		if c.ID == "FuboTV" {
			s.text = `{"config":true}`
		}
		if r := evaluate(c, s); r.Status != "yes" && r.Status != "page" {
			t.Error(c.ID, r)
		}
		if r := evaluate(c, sample{status: 200, text: "<title>Just a moment</title>"}); r.Reason != "challenge" {
			t.Error(c.ID, r)
		}
	}
}

// This test-only fixture runner never creates an HTTP client or executes
// upstream code. Replay the same sanitized observations in a separate oracle.
func TestOfflineParity(t *testing.T) {
	file := os.Getenv("MNET_MEDIA_FIXTURES")
	if file == "" {
		t.Skip("optional reference fixtures")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		ID, Name, Want, Reason, Stage string
		Samples                       []struct {
			Status               int
			Text, Path, Location string
			Header               http.Header
		}
	}
	if json.Unmarshal(data, &cases) != nil || len(cases) == 0 {
		t.Fatal("invalid fixtures")
	}
	catalog := map[string]check{}
	for _, c := range checks {
		catalog[c.ID] = c
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			c, ok := catalog[tc.ID]
			if !ok {
				t.Fatal(tc.ID)
			}
			r := runDetector(c, func(_, _, stage string) sample {
				if len(tc.Samples) == 0 {
					t.Fatal("unexpected request")
				}
				v := tc.Samples[0]
				tc.Samples = tc.Samples[1:]
				return sample{header: v.Header, stage: stage, status: v.Status, text: v.Text, path: v.Path, location: v.Location, redirected: v.Location != ""}
			})
			got := strings.TrimSpace(r.Status + " " + r.Code)
			t.Logf("MEDIA_RESULT %s %s %s", tc.Name, r.Status, r.Code)
			if len(tc.Samples) > 0 || got != tc.Want || (tc.Reason != "" && r.Reason != tc.Reason) || (tc.Stage != "" && r.Stage != tc.Stage) {
				t.Fatalf("%s/%s/%s want %s/%s/%s", got, r.Reason, r.Stage, tc.Want, tc.Reason, tc.Stage)
			}
		})
	}
}
