package media

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"
)

func netflix(a, b sample) Result {
	var cc string
	var hit *sample
	var missingTitle *sample
	for _, s := range []*sample{&a, &b} {
		if r := s.failure(); r.Status != "" {
			return r
		}
		// A missing title must not mask a valid og:video on the other
		// title. Nor can it establish the two-negative originals case.
		if s.status == 404 {
			missingTitle = s
			continue
		}
		if s.status != 200 {
			return s.missing()
		}
		if s == &a {
			// The inline context also contains signup and display countries.
			// Match only the request country, including JS-escaped quotes.
			_, raw, _ := strings.Cut(s.text, "netflix.reactContext")
			raw, _, _ = strings.Cut(raw, "</script>")
			text := strings.NewReplacer(`\x22`, `"`, `\u0022`, `"`, `\"`, `"`).Replace(raw)
			var model struct {
				Models struct {
					Geo struct {
						Data struct{ RequestCountry struct{ ID string } }
					}
				}
			}
			if embedded(text, "", &model) {
				cc = country(model.Models.Geo.Data.RequestCountry.ID)
			}
			if _, geo, ok := strings.Cut(text, `"geo"`); ok {
				text = geo
			}
			if cc == "" {
				cc = country(captureText(text, `"requestCountry"\s*:\s*\{[^{}]{0,160}?"id"\s*:\s*"([a-zA-Z]{2})"`))
			}
		}
		if strings.Contains(s.text, "og:video") {
			hit = s
		}
	}
	if hit != nil {
		return hit.yes(cc)
	}
	if missingTitle != nil {
		return missingTitle.missing()
	}
	for _, s := range []sample{a, b} {
		if s.truncated || !strings.Contains(s.text, "netflix.reactContext") {
			return s.missing()
		}
	}
	return a.result("partial", cc, "originals")
}

func premium(s sample) Result {
	if strings.Contains(s.text, "www.google.cn") || s.location == "www.google.cn" || strings.HasPrefix(s.location, "www.google.cn/") {
		return s.deny("CN")
	}
	if s.status != 200 {
		return s.missing()
	}
	// The reference sed expression keeps the last quoted countryCode.
	// Large pages can contain a different example market earlier on.
	cc := ""
	if i := strings.LastIndex(s.text, `"countryCode"`); i >= 0 {
		cc = country(captureText(s.text[i:], `^"countryCode"\s*:\s*"([A-Za-z]{2})"`))
	} else {
		cc = inlineCountry(s.text, "countryCode")
	}
	if cc != "" || strings.Contains(s.text, "purchaseButtonOverride") || strings.Contains(s.text, "Start trial") {
		return s.yes(cc)
	}
	if !s.truncated && strings.Contains(s.text, "ytInitialData") && strings.Contains(s.text, "YouTube") {
		return s.result("no", "", "no_offer")
	}
	return s.missing()
}

func embedded(text, marker string, dst any) bool {
	_, rest, ok := strings.Cut(text, marker)
	if !ok {
		return false
	}
	return json.NewDecoder(strings.NewReader(strings.TrimLeft(rest, " \t\r\n:="))).Decode(dst) == nil
}

// Bind location and support to the same response object. Marketing entries
// elsewhere on the page must not supply the country for a support flag.
type disneyLocation struct {
	CountryCode         string
	InSupportedLocation *bool
}

func disneySignal(text string) (string, *bool) {
	if !strings.Contains(text, `"inSupportedLocation"`) {
		return "", nil
	}
	var response struct {
		disneyLocation
		Location disneyLocation
		Data     struct {
			Me struct {
				Session struct {
					Location            disneyLocation
					InSupportedLocation *bool
				}
			}
		}
	}
	if json.Unmarshal([]byte(text), &response) != nil {
		return "", nil
	}
	session := response.Data.Me.Session
	if session.Location.InSupportedLocation == nil {
		session.Location.InSupportedLocation = session.InSupportedLocation
	}
	for _, loc := range []disneyLocation{session.Location, response.Location, response.disneyLocation} {
		if cc := country(loc.CountryCode); cc != "" && loc.InSupportedLocation != nil {
			return cc, loc.InSupportedLocation
		}
	}
	return "", nil
}

func disney(s sample) Result {
	if strings.Contains(s.text, "forbidden-location") || strings.Contains(s.path+s.location, "not-available-in-your-region") {
		return s.deny("")
	}
	preview := strings.Contains(s.path+s.location, "preview") && strings.Contains(s.path+s.location, "unavailable")
	if s.status != 200 {
		if preview {
			return s.deny("")
		}
		return s.missing()
	}
	// Only use a known geo object or the public locale configuration. Never
	// infer the viewer's country from the first entry in the marketing list.
	var config struct {
		Location         string
		AvailableLocales []string
		CountriesConfig  map[string]struct {
			Marketing struct{ RegionLanguages []string }
		}
	}
	cc := country(s.header.Get("Physical-Location"))
	support := ""
	if embedded(s.text, "window.langRegionRedirectProps", &config) {
		if code := country(config.Location); code != "" {
			cc = code
		}
		if m, ok := config.CountriesConfig[cc]; ok {
			for _, lang := range m.Marketing.RegionLanguages {
				if strings.HasSuffix(strings.ToUpper(lang), "-"+cc) {
					support = "true"
					break
				}
			}
		}
	}
	if code, flag := disneySignal(s.text); flag != nil {
		cc = code
		if *flag {
			support = "true"
		} else {
			support = "false"
		}
	}
	switch {
	case cc == "JP":
		return s.yes(cc)
	case preview:
		return s.deny(cc)
	case cc != "" && support == "false":
		return s.result("partial", cc, "soon")
	case cc != "" && support == "true":
		return s.yes(cc)
	default:
		return s.info(cc)
	}
}

func hbo(s sample) Result {
	cc := inlineCountry(s.text, "currentLocationTerritory")
	if cc == "" {
		cc = s.cookieRegion("countryCode")
	}
	if cc == "" {
		cc = inlineCountry(s.text, "homeMarket")
	}
	if strings.Contains(s.path+s.location, "geo-blocked") || strings.Contains(s.text, `"territory_not_supported"`) {
		return s.deny(cc)
	}
	if s.status != 200 {
		return s.missing()
	}
	if cc == "" {
		return s.missing()
	}
	var locales []string
	embedded(s.text, `"availableLocales"`, &locales)
	markets := map[string]bool{}
	for _, pair := range locales {
		if a, b, ok := strings.Cut(pair, "/"); ok && country(a) != "" && country(b) != "" {
			markets[country(a)] = true
		}
	}
	for _, m := range regexp.MustCompile(`"url"\s*:\s*"/([a-z]{2})/[a-z]{2}"`).FindAllStringSubmatch(s.text, -1) {
		markets[country(m[1])] = true
	}
	// An excluded market takes precedence over the VPN diagnostic.
	// A partial market list is not evidence of exclusion.
	if !markets[cc] && len(markets) >= 10 && !s.truncated {
		return s.deny(cc)
	}
	if regexp.MustCompile(`"(?:isVPN|isVpn)"\s*:\s*true\b`).MatchString(s.text) {
		return s.result("no", cc, "proxy")
	}
	if markets[cc] {
		return s.yes(cc)
	}
	return s.info(cc)
}

//go:embed regions.json
var names []byte
var countries = func() map[string]string {
	var out map[string]string
	if err := json.Unmarshal(names, &out); err != nil {
		panic(err)
	}
	return out
}()

func locationCountry(name string) string {
	name = strings.TrimSpace(name)
	if cc := country(countries[name]); cc != "" {
		return cc
	}
	if cc := country(name); cc != "" && countriesByCode[cc] {
		return cc
	}
	// Only use a terminal country name; a two-letter US state in a
	// composite label is not an ISO 3166 country.
	for _, sep := range []string{", ", " · ", " - ", " – ", " — "} {
		if i := strings.LastIndex(name, sep); i >= 0 {
			part := strings.TrimSpace(name[i+len(sep):])
			if cc := country(countries[part]); cc != "" {
				return cc
			}
			switch part {
			case "USA", "United States of America":
				return "US"
			case "UK":
				return "GB"
			case "Hong Kong SAR China":
				return "HK"
			}
		}
	}
	return ""
}

var countriesByCode = func() map[string]bool {
	out := map[string]bool{}
	for _, v := range countries {
		out[v] = true
	}
	return out
}()

func googleLocation(s sample) Result {
	if s.status != 200 {
		return s.missing()
	}
	// Anti-XSSI prefix and byte counts precede the framed RPC arrays.
	for line := range strings.SplitSeq(s.text, "\n") {
		if !strings.Contains(line, `"K4WWud"`) {
			continue
		}
		var frames [][]json.RawMessage
		if json.Unmarshal([]byte(line), &frames) != nil {
			continue
		}
		for _, row := range frames {
			if len(row) < 3 || string(row[1]) != `"K4WWud"` {
				continue
			}
			var raw string
			var value [][]json.RawMessage
			if json.Unmarshal(row[2], &raw) != nil || json.Unmarshal([]byte(raw), &value) != nil || len(value) == 0 || len(value[0]) < 2 {
				continue
			}
			var name, source string
			if json.Unmarshal(value[0][0], &name) != nil || json.Unmarshal(value[0][1], &source) != nil || !strings.HasPrefix(source, "S") {
				continue
			}
			// Never send arbitrary location names or coordinates to the controller.
			if code := locationCountry(name); code != "" {
				return s.info(code)
			}
			// The script prints a locality, not necessarily a country. Never leak
			// a street, locality or exact coordinates when no region is identifiable.
			if strings.HasPrefix(source, "SWML_DESCRIPTION_") && strings.TrimSpace(name) != "" {
				return s.result("info", "", "locality")
			}
		}
	}
	return s.missing()
}

func openAI(c check, get request) Result {
	web := get("HEAD", c.URL, "headers")
	if r := web.failure(); r.Status != "" {
		return r
	}
	redirect := web.redirected || (web.status >= 300 && web.status < 400 && web.location != "")
	if strings.Contains(web.location+web.path, "unsupported_country") {
		return web.deny("")
	}
	var partial *sample
	partialReason := "web_only"
	if c.ID == "ChatGPT" {
		ios := get("GET", "https://ios.chat.openai.com/", "mobile")
		if r := ios.failure(); r.Status != "" {
			return r
		}
		var details struct {
			CF json.RawMessage `json:"cf_details"`
		}
		_ = json.Unmarshal([]byte(ios.text), &details)
		blocked := strings.Contains(ios.text, "blocked_why_headline")
		unsupported := strings.Contains(ios.text, "unsupported_country_region_territory")
		isp := strings.Contains(string(details.CF), "(1)") || strings.Contains(string(details.CF), "(2)")
		// The web redirect selects the branch before mobile markers.
		// Keep explicit app refusal visible, without denying the web result.
		switch {
		case !redirect && blocked:
			return ios.result("no", "", "blocked")
		case !redirect && unsupported:
			return ios.deny("")
		case isp:
			if !redirect {
				return ios.result("no", "", "isp")
			}
			partial = &ios
		case blocked || unsupported || ios.status == 403:
			if !redirect {
				return ios.result("no", "", "blocked")
			}
			partial = &ios
			partialReason = "app_blocked"
		case ios.status >= 400:
			return ios.missing()
		}
	}
	if !redirect {
		if web.status == 403 {
			return web.result("no", "", "blocked")
		}
		if web.status >= 400 {
			return web.missing()
		}
		return web.result("no", "", "no_redirect")
	}
	trace := get("GET", c.URL+"cdn-cgi/trace", "trace")
	var cc string
	if trace.status == 200 {
		cc = country(captureText(trace.text, `(?m)^loc=([A-Z]{2})\r?$`))
	}
	if partial != nil {
		return partial.result("partial", cc, partialReason)
	}
	return web.yes(cc)
}

func copilot(c check, get request) Result {
	page := get("GET", c.URL, "page")
	if r := page.failure(); r.Status != "" {
		return r
	}
	cc := inlineCountry(page.text, "RevIpCC")
	api := get("GET", c.URL+"turing/conversation/chats?bundleVersion=1.1342.3-cplt.12", "api")
	if r := api.failure(); r.Status != "" {
		return r
	}
	doc := document(api.text)
	switch scalar(doc, "result.value") {
	case "Success":
		if api.status == 200 {
			return api.yes(cc)
		}
	case "UnavailableInRegion", "RegionNotSupported":
		return api.deny(cc)
	}
	if obj, ok := doc.(map[string]any); ok && api.status == 200 {
		if _, hasResult := obj["result"]; hasResult {
			if chats, hasChats := obj["chats"].([]any); hasChats && len(chats) == 0 {
				if result, ok := obj["result"].(map[string]any); ok && len(result) == 0 {
					return api.result("no", cc, "refused")
				}
				if obj["result"] == nil {
					return api.result("unknown", "", "endpoint")
				}
			}
			if scalar(doc, "result.value") != "" {
				return api.result("no", cc, "refused")
			}
		}
	}
	return api.missing()
}

func tiktok(c check, get request) Result {
	page := get("GET", c.URL, "page")
	if r := page.failure(); r.Status != "" {
		return r
	}
	if page.status != 200 {
		return page.missing()
	}
	api := get("POST", tiktokURL, "api")
	if r := api.failure(); r.Status != "" {
		return r
	}
	// Only the effective homepage URL determines the landing decision.
	// A POST redirect is not a region response; never replay or follow it.
	limited := strings.HasSuffix(page.path, "/about") || strings.Contains(page.path, "/status") || strings.Contains(page.path, "landing")
	cc := ""
	if api.status == 200 {
		cc = country(scalar(document(api.text), "data.store_region"))
	}
	if limited {
		if cc == "CN" {
			return api.result("partial", cc, "douyin")
		}
		return page.deny(cc)
	}
	if cc != "" {
		return api.yes(cc)
	}
	if api.status >= 300 && api.status < 400 && (strings.HasPrefix(api.location, "www.tiktok.com/") || strings.HasPrefix(api.location, "/")) {
		return page.result("page", "", "route")
	}
	return api.missing()
}
func hotstar(c check, get request) Result {
	api := get("GET", "https://api.hotstar.com/o/v1/page/1557?offset=0&size=20&tao=0&tas=20", "api")
	if r := api.failure(); r.Status != "" {
		return r
	}
	if api.status == 475 {
		return api.deny("")
	}
	if api.status != 401 {
		return api.missing()
	}
	h := get("HEAD", c.URL, "headers")
	if r := h.failure(); r.Status != "" {
		return r
	}
	cc := h.cookieRegion("geo")
	if cc == "" {
		return h.missing()
	}
	page := get("GET", c.URL, "page")
	if r := page.failure(); r.Status != "" {
		return r
	}
	loc := country(strings.Trim(page.path, "/"))
	if page.status == 200 && loc == "" && page.path == "/" {
		return page.deny(cc)
	}
	if loc == "" || page.status != 200 {
		return page.missing()
	}
	if cc == loc {
		return page.yes(cc)
	}
	return page.deny(cc)
}
