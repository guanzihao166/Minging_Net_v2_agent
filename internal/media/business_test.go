package media

import (
	"strings"
	"testing"
)

func TestPlatformErrorBoundaries(t *testing.T) {
	byID := map[string]check{}
	for _, c := range checks {
		byID[c.ID] = c
	}
	for _, tc := range []struct {
		id                 string
		status             int
		body, want, reason string
	}{
		{"TrueID", 200, `<html><head><META name="robots"><script src="/_Incapsula_Resource?x=1"></script></head><body> </body></html>`, "unknown", "challenge"},
		{"TrueID", 200, `<title>TrueID</title><script src="/_Incapsula_Resource?x=1"></script>`, "page", "public"},
		{"TrueID", 200, `<template><script src="/_Incapsula_Resource"></script></template>`, "unknown", "public"},
		{"TrueID", 200, `<script src="/_Incapsula_Resource.js"></script>`, "unknown", "public"},
		{"videoland", 200, `{"data":{"isOnboardingGeoBlocked":false}}`, "yes", "signal"},
		{"videoland", 200, `{"data":{"isOnboardingGeoBlocked":true}}`, "no", "region"},
		{"videoland", 200, `{"data":{"isOnboardingGeoBlocked":null}}`, "unknown", "parse"},
		{"videoland", 200, `{"data":{"isOnboardingGeoBlocked":"false"}}`, "unknown", "parse"},
		{"videoland", 200, `{"data":{"isOnboardingGeoBlocked":false},"errors":[{}]}`, "unknown", "service_error"},
		{"videoland", 403, `{"data":{"isOnboardingGeoBlocked":false}}`, "unknown", "blocked"},
		{"videoland", 404, "", "invalid", "endpoint"},
		{"videoland", 404, "temporarily unavailable", "unknown", "endpoint"},
		{"videoland", 429, "", "unknown", "rate_limit"},
		{"Channel5", 403, `{"code":"4003"}`, "yes", "http_rule"},
		{"Channel5", 403, `{"note":"4003"}`, "unknown", "blocked"},
		{"Channel5", 503, `{"code":"4003"}`, "unknown", "http"},
		{"Channel5", 403, `<title>Just a moment</title>`, "unknown", "challenge"},
		{"ESPNPlus", 200, `{"offer":{"countryCode":"US"},"inSupportedLocation":true}`, "unknown", "parse"},
		{"DMMTV", 200, `{"block_status":"FOREIGN","error":{"code":"UNAUTHORIZED"}}`, "no", "region"},
		{"DMMTV", 401, `{"message":"UNAUTHORIZED"}`, "unknown", "blocked"},
		{"DMMTV", 200, `{"is_blocked":true,"block_status":"FOREIGN"}`, "no", "region"},
		{"Telasa", 400, `{"status":{"type":"BadRequest","subtype":"InvalidDeviceID"}}`, "unknown", "blocked"},
		{"Telasa", 200, `{"status":{"type":"OK","subtype":"IPLocationNotAllowed"}}`, "no", "region"},
		{"unext", 400, `{"errors":[{"extensions":{"code":"CSRF_ERROR"}}]}`, "unknown", "blocked"},
		{"LiTV", 404, "<html>not found noindex</html>", "invalid", "endpoint"},
		{"LiTV", 404, "not found", "unknown", "endpoint"},
		{"BilibiliTW", 200, `{"code":-403}`, "unknown", "parse"},
		{"DiscoveryPlus", 404, "<html>not found</html>", "invalid", "endpoint"},
		{"DiscoveryPlusUK", 200, `{"data":{"attributes":{"currentLocationTerritory":"us"}}}`, "no", "region"},
		{"TVer", 200, `<html><title>TVer</title>project_id</html>`, "page", "public"},
		{"MegogoTV", 200, `{"status":502}`, "no", "region"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			r := runDetector(byID[tc.id], func(method, target, stage string) sample {
				if tc.id == "videoland" {
					body, ct := postBody(target)
					if method != "POST" || stage != "api" || target != videolandURL || ct != "application/json" ||
						scalar(document(body), "query") != "query IsOnboardingGeoBlocked { isOnboardingGeoBlocked }" {
						t.Fatal("expected anonymous geolocation query")
					}
				}
				if tc.id == "LiTV" || tc.id == "DMMTV" {
					body, ct := postBody(target)
					if method != "POST" || ct == "" || body == "" || strings.Contains(body, "puid") || strings.Contains(body, "token") {
						t.Fatal("unexpected anonymous metadata request")
					}
				}
				return sample{status: tc.status, text: tc.body, stage: stage}
			})
			if r.Status != tc.want || r.Reason != tc.reason || r.HTTP != tc.status {
				t.Fatalf("%+v want %s/%s", r, tc.want, tc.reason)
			}
		})
	}
}

func TestEveryArchivedCheckSkipsTransport(t *testing.T) {
	count := 0
	for _, c := range checks {
		if c.Kind != "retired" && c.Kind != "invalid" {
			continue
		}
		count++
		r := runDetector(c, func(_, _, _ string) sample { t.Fatalf("archived platform %s made a request", c.ID); return sample{} })
		if r.Status != c.Kind || r.Reason != c.Kind || r.HTTP != 0 || r.Code != "" {
			t.Fatal(c.ID, r)
		}
	}
	if count != 18 {
		t.Fatal("review archive set", count)
	}
}
