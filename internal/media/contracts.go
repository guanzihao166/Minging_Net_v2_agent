package media

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func document(text string) any {
	var doc any
	if !json.Valid([]byte(text)) {
		return nil
	}
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	if d.Decode(&doc) != nil {
		return nil
	}
	return doc
}

func scalar(doc any, path string) string {
	for key := range strings.SplitSeq(path, ".") {
		obj, ok := doc.(map[string]any)
		if !ok {
			return ""
		}
		doc = obj[key]
	}
	switch v := doc.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func oneOf(value, list string) bool {
	return value != "" && slices.Contains(strings.Split(list, ";"), value)
}
func contract(c check, s sample) Result {
	doc := document(s.text)
	value := scalar(doc, c.Field)
	cc := country(scalar(doc, c.Region))
	// Public HTML is not an API verdict. Preserve the landing page signal
	// when no structured response is available.
	if c.Kind == "public_json" && doc == nil {
		if c.ID == "DiscoveryPlus" && s.status == 404 && strings.Contains(strings.ToLower(s.text), "<html") {
			return s.result("invalid", "", "endpoint")
		}
		return publicPage(c, s)
	}
	if verdict := businessDecision(c, s, doc, value, cc); verdict.Status != "" {
		return verdict
	}
	if c.ID == "ViuTV" && value == "MISSING_INPUT" {
		return s.result("unknown", "", "endpoint")
	}
	if c.ID == "MyTVSuper" {
		cc = country(scalar(doc, "country_code"))
		if value != "" && value != "1" {
			return s.deny(cc)
		}
	}
	if c.ID == "Lemino" && s.status == 403 && strings.Contains(s.text, "CloudFront") {
		return s.result("no", "", "blocked")
	}
	if c.ID == "MYTV" && value == "500" {
		return s.result("unknown", "", "service_error")
	}
	if c.ID == "SlingTV" && cc == "" {
		cc = map[string]string{"HKG": "HK", "USA": "US", "SGP": "SG", "JPN": "JP", "TWN": "TW", "GBR": "GB", "CAN": "CA", "AUS": "AU", "CHN": "CN", "DEU": "DE", "KOR": "KR"}[strings.ToUpper(scalar(doc, "country"))]
	}
	if strings.HasPrefix(c.ID, "BGlobal") && s.status == 200 {
		if v, err := strconv.Atoi(value); err == nil && v != 0 {
			return s.result("no", "", "refused")
		}
	}
	if oneOf(value, c.Deny) {
		return s.deny(cc)
	}
	// As in the reference, honor the explicit readiness code even on HTTP 400.
	// An arbitrary error or an unrecognized code must not count as a pass.
	if c.ID == "Lemino" && s.status == 400 && value == "WEBW300100" {
		return s.yes("")
	}
	if (s.status == 200 || c.ID == "wowow" && (s.status == 401 || s.status == 403)) && oneOf(value, c.Allow) {
		return s.yes(cc)
	}
	if cc != "" && s.status == 200 {
		return s.info(cc)
	}
	return s.missing()
}

func compareRegion(c check, s sample) Result {
	if c.ID == "AbemaTV_IPTest" && s.status == 403 {
		return s.result("no", "", "refused")
	}
	if s.status != 200 {
		return s.missing()
	}
	var cc string
	switch c.ID {
	case "Crackle":
		cc = country(s.header.Get(c.Field))
	case "Crunchyroll", "CBCGem", "SonyLiv", "NBCTV", "TLCGO":
		cc = inlineCountry(s.text, c.Field)
	default:
		value := scalar(document(s.text), c.Field)
		if c.ID == "NHKPlus" && value == "other" {
			return s.deny("")
		}
		cc = country(value)
	}
	if cc == "" {
		return s.missing()
	}
	if c.ID == "AbemaTV_IPTest" && cc != "JP" {
		return s.result("partial", cc, "overseas")
	}
	if cc == c.Allow {
		return s.yes(cc)
	}
	return s.deny(cc)
}

// These legacy menus have only a public landing page, not a playback API.
// Only a recognisable title can establish page reachability, never playback.
var titles = map[string]string{
	"NetflixCDN": "fast.com", "Fox": "fox", "EPIX": "mgm+", "encoreTVB": "encoretvb", "SkyGo": "sky", "Joyn": "joyn", "SKY_DE": "sky", "NLZIET": "nlziet", "BahamutAnime": "動畫瘋", "ofiii": "ofiii", "TVer": "tver", "VideoMarket": "ビデオマーケット", "RakutenMagazine": "楽天マガジン", "Stan": "stan", "7plus": "7plus", "NeonTV": "neon", "MaoriTV": "māori", "Wavve": "wavve", "Tving": "tving", "GalaxyPlay": "galaxy play", "EurosportRO": "eurosport", "DMM": "dmm", "MegogoTV": "megogo", "SpotvNow": "spotv", "VTVcab": "vtvcab",
	"DiscoveryPlus": "discovery", "DiscoveryPlusUK": "discovery", "ESPNPlus": "espn", "4GTV": "4gtv", "TV360": "tv360", "TrueID": "trueid", "SetantaSports": "setanta", "MathsSpot": "mathsspot", "videoland": "videoland", "NPO_Start_Plus": "npo", "HuluUS": "hulu", "Starz": "starz",
}

func publicPage(c check, s sample) Result {
	if s.status != 200 {
		return s.missing()
	}
	title := strings.ToLower(captureText(s.text, `(?is)<title(?:\s[^>]*)?>([^<]{1,512})</title>`))
	if c.ID == "MathsSpot" && strings.Contains(title, "now.gg mobile cloud") {
		return s.result("page", "", "moved")
	}
	if c.ID == "TVer" && strings.Contains(s.text, `id="__NEXT_DATA__"`) && strings.Contains(s.text, "tver.jp") && strings.Contains(s.text, "TVer") {
		return s.result("page", "", "public")
	}
	if brand := titles[c.ID]; brand != "" && strings.Contains(title, brand) {
		return s.result("page", "", "public")
	}
	if s.truncated {
		return s.missing()
	}
	return s.result("unknown", "", "public")
}

func publicSignal(c check, s sample) Result {
	if r := providerSignal(c, s); r.Status != "" {
		return r
	}
	if c.ID == "MaoriTV" && s.location == "www.maoriplus.co.nz" {
		return s.result("page", "", "moved")
	}
	evidence := strings.ToLower(s.path + "\n" + s.location + "\n" + s.text)
	for phrase := range strings.SplitSeq(strings.ToLower(c.Deny), ";") {
		if phrase != "" && strings.Contains(evidence, phrase) {
			return s.deny("")
		}
	}
	return publicPage(c, s)
}

func evaluate(c check, s sample) Result {
	// These endpoints assign opposite meanings to the same HTTP status.
	if s.status == 500 && s.reason == "" {
		switch c.ID {
		case "mora":
			return s.result("no", "", "http_rule")
		case "BeinConnect":
			return s.result("page", "", "http_rule")
		}
	}
	if r := s.failure(); r.Status != "" {
		// Some upstream checks deliberately classify only a particular HTTP
		// response. Retain the challenge diagnosis, never infer geo from it.
		if s.status == 403 && r.Reason == "challenge" && (c.Kind == "http" || c.Kind == "head") && oneOf("403", c.Deny) {
			return s.result("no", "", "challenge")
		}
		return r
	}
	switch c.Kind {
	case "http", "head":
		// StarHub's reference expects 200. A missing manifest does not
		// prove a regional block or that the entire service has retired.
		if c.ID == "StarhubTVPlus" && s.status == 404 {
			return s.result("no", "", "http_rule")
		}
		status := strconv.Itoa(s.status)
		if oneOf(status, c.Deny) {
			return s.result("no", "", "refused")
		}
		if oneOf(status, c.Allow) {
			return s.result("page", "", "reachable")
		}
		return s.missing()
	case "country":
		return compareRegion(c, s)
	case "json", "public_json":
		return contract(c, s)
	case "page":
		return marketPage(c, s)
	case "public":
		return publicSignal(c, s)
	}
	switch c.ID {
	case "DisneyPlus":
		return disney(s)
	case "HBOMax":
		return hbo(s)
	case "YouTube_Premium":
		return premium(s)
	case "Google":
		if s.status == 404 || s.status == 405 {
			return s.result("invalid", "", "endpoint")
		}
		return googleLocation(s)
	case "Gemini_location":
		return googleLocation(s)
	case "Claude":
		if strings.Contains(s.path+s.location, "unavailable") {
			return s.deny("")
		}
		if s.status == 200 && (strings.Contains(s.text, "Claude") || strings.HasPrefix(s.path, "/login")) {
			return s.yes("")
		}
	case "PrimeVideo_Region":
		if s.status == 200 {
			return s.info(inlineCountry(s.text, "currentTerritory"))
		}
	case "Spotify":
		if s.status == 200 {
			return s.info(inlineCountry(s.text, "geoCountry"))
		}
	case "HuluUS":
		if s.location == "www.disneyplus.com/" {
			return s.result("page", "", "moved")
		}
		switch scalar(document(s.text), "error.name") {
		case "GEO_BLOCKED":
			return s.deny("")
		case "LOGIN_FORBIDDEN":
			if s.status == 200 || s.status == 403 {
				return s.result("yes", "", "http_rule")
			}
		}
		return publicPage(c, s)
	case "iQYI_Region":
		if s.status < 400 {
			cc := country(captureText(s.header.Get("X-Custom-Client-IP"), `:([a-zA-Z]{2})\s*$`))
			if cc == "CN" {
				return s.result("partial", cc, "mainland")
			}
			for _, cookie := range (&http.Response{Header: s.header}).Cookies() {
				if cookie.Name != "mod" {
					continue
				}
				if strings.EqualFold(cookie.Value, "intl") {
					return s.deny(cc)
				}
				// The mod cookie may contain a market plus a language.
				locale, _, _ := strings.Cut(cookie.Value, "_")
				locale, _, _ = strings.Cut(locale, "-")
				if locale := country(locale); countriesByCode[locale] {
					if cc == "" {
						cc = locale
					}
					return s.yes(cc)
				}
			}
			return s.info(cc)
		}
	case "Zee5":
		if s.status < 400 {
			return s.info(s.cookieRegion("country"))
		}
	case "Eurosport":
		// A 403 can still identify the market, never playback eligibility.
		if s.status < 400 || s.status == 403 {
			return s.info(s.cookieRegion("eurosport_country_code"))
		}
	case "Dazn":
		if strings.Contains(s.text, "Security policy has been breached") || strings.Contains(s.text, "Forbidden") {
			return s.result("no", "", "blocked")
		}
		doc := document(s.text)
		cc := country(scalar(doc, "Region.GeolocatedCountry"))
		switch scalar(doc, "Region.isAllowed") {
		case "true":
			if s.status == 200 {
				return s.yes(cc)
			}
		case "false":
			return s.deny(cc)
		}
	case "TVBAnywhere":
		doc := document(s.text)
		cc := country(scalar(doc, "country"))
		if cc == "HK" && s.status == 200 {
			return s.result("partial", cc, "mytv")
		}
		switch scalar(doc, "allow_in_this_country") {
		case "true":
			if s.status == 200 {
				return s.yes(cc)
			}
		case "false":
			return s.deny(cc)
		}
	case "BilibiliAnimeNew":
		if s.status != 200 {
			return s.missing()
		}
		doc := document(s.text)
		v := scalar(doc, "data.country_code")
		if v == "" {
			v = scalar(doc, "country_code")
		}
		if cc := map[string]string{"86": "CN", "886": "TW", "852": "HK", "853": "MO"}[v]; cc != "" {
			return s.yes(cc)
		}
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return s.deny("")
		}
	case "YouTube_CDN":
		return cdnLocation(s)
	case "Steam":
		if s.status == 200 {
			return s.info(strings.ToUpper(captureText(s.text, `(?i)priceCurrency["']?[^A-Za-z]{0,20}(?:content=["'])?([a-z]{3})\b`)))
		}
	case "Wikipedia_Editable":
		var account struct {
			Query struct {
				UserInfo struct {
					BlockID int
					Rights  []string
				}
			}
		}
		if s.status == 200 && json.Unmarshal([]byte(s.text), &account) == nil {
			u := account.Query.UserInfo
			if u.BlockID > 0 {
				return s.result("no", "", "blocked")
			}
			if slices.Contains(u.Rights, "edit") {
				return s.yes("")
			}
		}
	case "BBCiPLAYER":
		if strings.Contains(s.text, "geolocation") {
			return s.deny("")
		}
		if s.status == 200 && regexp.MustCompile(`"media"\s*:\s*\[\s*\{`).MatchString(s.text) {
			return s.yes("")
		}
	case "Starz":
		doc := document(s.text)
		access, allowed, proxy := scalar(doc, "isAllowedAccess"), scalar(doc, "isAllowedCountry"), scalar(doc, "isKnownProxy")
		if proxy == "true" {
			return s.result("no", "", "proxy")
		}
		if allowed == "false" || access == "false" {
			return s.deny("")
		}
		if access == "true" && allowed == "true" && proxy == "false" && s.status == 200 {
			return s.yes("")
		}
		return publicPage(c, s)
	case "AISPlay":
		switch s.header.Get("X-Geo-Protection-System-Status") {
		case "ALLOW":
			if s.status == 200 {
				return s.yes("")
			}
		case "BLOCK":
			return s.deny("")
		}
	case "KBSDomestic", "KBSAmerican":
		var config map[string]json.RawMessage
		text := strings.ReplaceAll(s.text, `\"`, `"`)
		if s.status == 200 && (embedded(text, `ipck = JSON.parse('`, &config) || embedded(text, `"ipck"`, &config)) {
			if v, ok := config[strings.TrimPrefix(c.ID, "KBS")]; ok {
				if string(v) != "true" && string(v) != "false" {
					return s.missing()
				}
				if string(v) == "true" {
					return s.yes("")
				}
				return s.deny("")
			}
		}
	case "Molotov":
		doc := document(s.text)
		v, ok := doc.(bool)
		if m, isObj := doc.(map[string]any); isObj {
			v, ok = m["is_france"].(bool)
		}
		if ok && s.status == 200 {
			if v {
				return s.yes("FR")
			}
			return s.deny("")
		}
	case "FOD":
		var v struct {
			Value   string `xml:",chardata"`
			Allowed string `xml:"allowed"`
			Flag    struct {
				Type string `xml:"TYPE,attr"`
			} `xml:"FLAG"`
		}
		if s.status == 200 && xml.Unmarshal([]byte(s.text), &v) == nil {
			switch strings.TrimSpace(v.Value + v.Allowed + v.Flag.Type) {
			case "true":
				return s.yes("JP")
			case "false":
				return s.deny("")
			}
		}
	case "Radiko":
		if strings.Contains(s.text, `class="OUT"`) {
			return s.deny("")
		}
		if s.status == 200 && strings.Contains(s.text, "JAPAN") {
			return s.yes("JP")
		}
	case "RaiPlay":
		if strings.Contains(s.text, "no_available") {
			return s.deny("")
		}
		if s.status == 200 && strings.Contains(s.text, "<url") {
			return s.yes("")
		}
	case "ABCiView":
		if strings.Contains(s.text, "unavailable outside Australia") {
			return s.deny("")
		}
		if s.status == 200 && scalar(document(s.text), "id") != "" {
			return s.yes("AU")
		}
	case "Crave":
		if strings.Contains(s.text, "Geo Constraint Restrictions") {
			return s.deny("")
		}
		if s.status == 404 && scalar(document(s.text), "Message") == "Object not found or expired" {
			return s.result("invalid", "", "endpoint")
		}
		if s.status == 200 && !s.truncated {
			var manifest struct {
				XMLName xml.Name   `xml:"MPD"`
				Periods []struct{} `xml:"Period"`
			}
			if xml.Unmarshal([]byte(s.text), &manifest) == nil && len(manifest.Periods) > 0 {
				return s.yes("")
			}
		}
	case "meWATCH":
		if s.status == 400 && scalar(document(s.text), "message") == "Request failed validation." {
			return s.result("invalid", "", "endpoint")
		}
		if strings.Contains(s.text, "location that is not permitted") {
			return s.deny("")
		}
		var rows []struct{ Delivery string }
		if s.status == 200 && json.Unmarshal([]byte(s.text), &rows) == nil && len(rows) > 0 && rows[0].Delivery != "" {
			return s.yes("")
		}
	}
	return s.missing()
}
