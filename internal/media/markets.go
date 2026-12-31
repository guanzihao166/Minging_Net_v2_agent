package media

import (
	"net/http"
	"regexp"
	"strings"
)

// Only inspect a redirect. The request transport still rejects cross-site
// destinations. Region path fragments are normalized, never sent as raw URLs.
func pathRegion(path string) string {
	first, _, _ := strings.Cut(strings.TrimLeft(path, "/"), "/")
	if code := country(first); countriesByCode[code] {
		return code
	}
	return ""
}

func viaplay(c check, get request) Result {
	plan := get("GET", c.URL, "page")
	if r := plan.failure(); r.Status != "" {
		return r
	}
	if strings.Contains(plan.location+plan.path, "region-blocked") {
		return plan.deny("")
	}
	if plan.location == "checkout.viaplay.se" || plan.location == "checkout.viaplay.se/" {
		// The .pl service now redirects to the Swedish checkout. Never fetch
		// a response-provided URL; only this reviewed fixed origin is eligible.
		plan = get("GET", "https://checkout.viaplay.se/", "headers")
		if r := plan.failure(); r.Status != "" {
			return r
		}
		if strings.Contains(plan.location+plan.path, "region-blocked") {
			return plan.deny("")
		}
	}
	if plan.status != 200 && !strings.HasPrefix(plan.location, "/") {
		return plan.missing()
	}
	home := get("GET", "https://viaplay.com/", "headers")
	if r := home.failure(); r.Status != "" {
		return r
	}
	if home.status >= 300 && home.status < 400 {
		path := strings.TrimPrefix(home.location, "viaplay.com")
		if cc := pathRegion(path); cc != "" {
			return home.result("yes", cc, "route")
		}
	}
	return home.missing()
}

func marketPage(c check, s sample) Result {
	path := strings.ToLower(s.path)
	loc := strings.ToLower(s.location)
	landing := path + "\n" + loc
	body := func(phrase string) bool { return strings.Contains(strings.ToLower(s.text), phrase) }
	var cc string
	switch c.ID {
	case "AcornTV":
		if s.status == 403 {
			return s.result("no", "", "refused")
		}
		if body("not yet available in your country") {
			return s.deny("")
		}
	case "HuluJP":
		if s.status == 403 {
			return s.result("no", "", "refused")
		}
		if strings.Contains(landing, "restrict") {
			return s.deny("")
		}
	case "ParamountPlus":
		if s.status == 403 {
			return s.result("no", "", "refused")
		}
		if strings.Contains(landing, "/intl") || strings.Contains(landing, "region-blocked") {
			return s.deny("")
		}
		cc = pathRegion(path)
		if path == "/" {
			cc = "US"
		}
	case "PlutoTV":
		if strings.Contains(landing, "thanks-for-watching") {
			return s.deny("")
		}
		cc = pathRegion(path)
	case "Afreeca":
		if strings.HasPrefix(loc, "vod.sooplive.com/player/") {
			return s.result("page", "", "moved")
		}
		if body("document.location.href='https://vod.afreecatv.com'") || strings.Contains(landing, "notavailable") {
			return s.deny("")
		}
	case "CanalPlus":
		if strings.Contains(landing, "other-country-blocking") || strings.HasPrefix(loc, "www.canalplus.com/othercountry/") {
			return s.deny("")
		}
	case "NFLPlus":
		if loc == "www.dazn.com/nfl" {
			return s.result("page", "", "moved")
		}
		if strings.Contains(landing, "nflgamepass") {
			return s.deny("")
		}
	case "SkyShowTime":
		if strings.Contains(loc, "where-can-i-stream") {
			return s.deny("")
		}
		if s.status >= 300 && s.status < 400 {
			if cc = pathRegion(strings.TrimPrefix(loc, "www.skyshowtime.com")); cc != "" {
				return s.result("yes", cc, "route")
			}
		}
	case "CoupangPlay":
		if strings.Contains(loc, "/not-available") {
			return s.deny("")
		}
		if s.status == http.StatusOK || (s.status >= 300 && s.status < 400 && (strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "www.coupangplay.com/"))) {
			return s.result("yes", "", "route")
		}
	case "DirecTVGO":
		if strings.Contains(landing, "proximamente") {
			return s.deny("")
		}
		cc = pathRegion(path)
		if cc == "" {
			return s.missing()
		}
		// The script reads the final URL even when the signup page has
		// disappeared. Preserve the market without claiming playback.
		if s.status == 404 {
			return s.result("info", cc, "endpoint")
		}
	case "BritBox":
		cc = pathRegion(path)
		if strings.Contains(landing, "locationnotvalidated") {
			return s.deny(cc)
		}
	case "TubiTV":
		if strings.HasPrefix(loc, "gdpr.tubi.tv/") || loc == "gdpr.tubi.tv" || strings.EqualFold(s.host, "gdpr.tubi.tv") {
			return s.deny("")
		}
	case "RakutenTV":
		if strings.Contains(landing, "waitforit") {
			return s.deny("")
		}
		cc = pathRegion(path)
	case "Sky_CH":
		if strings.Contains(landing, "out-of-country") {
			return s.deny("")
		}
	case "Amediateka", "PeacockTV":
		if strings.Contains(landing, "unavailable") {
			return s.deny("")
		}
	case "MyVideo":
		if strings.Contains(landing, "serviceareablock") {
			return s.deny("")
		}
	case "Channel9":
		if strings.Contains(landing, "geoblock") {
			return s.deny("")
		}
	case "Docplay":
		if strings.Contains(landing, "geoblocked") {
			return s.deny("")
		}
	case "DAnimeStore":
		if strings.Contains(s.text, "海外") {
			return s.deny("")
		}
	case "EroGameSpace":
		if strings.Contains(s.text, "地域制限") {
			return s.deny("")
		}
		if !strings.Contains(s.text, "18歳") {
			return s.missing()
		}
	case "ClipTV":
		if strings.Contains(s.text, c.Deny) {
			return s.deny("")
		}
		if !body("clip tv") && !body("cliptv") {
			return s.missing()
		}
	case "FuboTV":
		if body("forbidden ip") {
			return s.result("no", "", "blocked")
		}
		if s.status == 200 && document(s.text) != nil {
			return s.result("page", "", "reachable")
		}
		return s.missing()
	case "FXNOW":
		if body("is not accessible") {
			return s.deny("")
		}
	case "Shudder":
		if body("not available") {
			return s.deny("")
		}
	case "NBATV":
		if body("service is not available in your region") {
			return s.deny("")
		}
	case "MXPlayer":
		if body("we are currently not available in your region") {
			return s.deny("")
		}
	default:
		return s.missing()
	}
	if s.status != 200 || !strings.Contains(strings.ToLower(s.text[:min(len(s.text), 16384)]), "<html") {
		return s.missing()
	}
	// No geographical block page was seen. Do not turn an empty, truncated
	// body or a generic login page into a playback claim.
	if s.truncated || strings.Contains(path, "/login") || strings.Contains(path, "/signin") || strings.Contains(path, "/error") || strings.Contains(path, "/consent") || !strings.Contains(strings.ToLower(s.text), "</html>") {

		return s.result("page", cc, "reachable")
	}
	return s.result("yes", cc, "route")
}

func cdnLocation(s sample) Result {
	if s.status != 200 {
		return s.missing()
	}
	name := captureText(s.text, `(?i)=>\s*([a-z0-9_-]+)`)
	// A site may use an ISP prefix or an embedded metro label. Strip the
	// node suffix but never upload a network name, address or address range.
	code := captureText(name, `(?i)^(?:[a-z0-9_]+-)?([a-z]{3})[0-9]+`)
	if code == "" {
		code = captureText(name, `(?i)^[a-z0-9_]+-([a-z]{3})$`)
	}
	if code == "" {
		code = captureText(name, `(?i)^nc([a-z]{3})[a-z]-[a-z]{2}$`)
	}
	if !regexp.MustCompile(`^[A-Za-z]{3}$`).MatchString(code) {
		return s.missing()
	}
	return s.info(strings.ToUpper(code))
}
