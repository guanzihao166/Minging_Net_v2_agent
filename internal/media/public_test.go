package media

import "testing"

func TestProviderSignals(t *testing.T) {
	byID := map[string]check{}
	for _, c := range checks {
		byID[c.ID] = c
	}
	for _, tc := range []struct{ id, body, want, reason, region string }{
		{"SpotvNow", `[{"error_subcode":"CLIENT_GEO","client_geo":"jp"}]`, "no", "region", "JP"},
		{"SpotvNow", `[{"client_geo":"JP"},{"error_subcode":"CLIENT_GEO"}]`, "unknown", "parse", ""},
		{"SKY_DE", `{"client_geo":"DE"}`, "unknown", "parse", ""},
		{"SKY_DE", `{"error_subcode":"CLIENT_GEO"}`, "no", "region", ""},
		{"MaoriTV", `[{"error_subcode":"OTHER"}]`, "unknown", "service_error", ""},
		{"encoreTVB", `{"account_id":123}`, "yes", "signal", ""},
		{"encoreTVB", `{"account_id":123,"error_subcode":"CLIENT_GEO"}`, "no", "region", ""},
		{"encoreTVB", `{"ad":{"account_id":123}}`, "unknown", "parse", ""},
		{"Joyn", `{"errors":[{"extensions":{"code":"ENT_AssetNotAvailableInCountry"}}]}`, "no", "region", ""},
		{"EurosportRO", `{"message":"access.denied.geoblocked"}`, "unknown", "parse", ""},
		{"NeonTV", `{"error":{"code":"RESTRICTED_GEOLOCATION"}}`, "no", "region", ""},
		{"TVer", `{"geoblocked":true,"project_id":"example"}`, "no", "region", ""},
		{"encoreTVB", `{"account_id":false}`, "unknown", "parse", ""},
		{"NeonTV", "<title>Neon</title><template><template>test</template>RESTRICTED_GEOLOCATION</template>", "page", "public", ""},
		{"Stan", "VPNDetected", "no", "proxy", ""},
		{"Stan", `{"VPNDetected":false}`, "unknown", "parse", ""},
		{"DMM", "<title>DMM</title><script>const msg='Access is denied'</script>", "page", "public", ""},
		{"DMM", "<p>Access is denied.</p>", "no", "refused", ""},
		{"SkyGo", "<b>You don&#39;t have permission to access</b>", "no", "refused", ""},
		{"7plus", "<p>This service is not available in your region.</p>", "no", "region", ""},
		{"EPIX", "<title>MGM+</title><!-- MGM+ is only available in the United States -->", "page", "public", ""},
		{"TVer", `{"geoblocked":false}`, "unknown", "parse", ""},
		{"ofiii", `{"geo_blocked":true}`, "no", "region", ""},
		{"RakutenMagazine", "<title>楽天マガジン</title><a href='/out-of-country'>help</a>", "page", "public", ""},
		{"NLZIET", "<title>NLZIET</title><template>CountryNotAllowed</template>", "page", "public", ""},
		{"BahamutAnime", "<title>動畫瘋</title><p>此地區無法觀看</p>", "no", "region", ""},
	} {
		t.Run(tc.id, func(t *testing.T) {
			got := evaluate(byID[tc.id], sample{status: 200, text: tc.body})
			if got.Status != tc.want || got.Reason != tc.reason || got.Code != tc.region {
				t.Errorf("got %+v; want %s/%s/%s", got, tc.want, tc.reason, tc.region)
			}
		})
	}
}

func TestPublicDictionariesAreNotDenials(t *testing.T) {
	for _, c := range checks {
		if c.Kind != "public" {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			got := evaluate(c, sample{status: 200, text: "<script>const errors=['" + c.Deny + "']</script><title>" + titles[c.ID] + "</title>"})
			if got.Status != "page" {
				t.Fatalf("localization data changed verdict: %+v", got)
			}
		})
	}
}
