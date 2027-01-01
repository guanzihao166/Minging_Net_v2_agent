package media

import (
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

// Pages frequently ship dictionaries of every possible denial. Only the
// active error object or a rendered notice is evidence for this request.
func publicSignal(c check, s sample) Result {
	if r := providerSignal(c, s); r.Status != "" {
		return r
	}
	if c.ID == "MaoriTV" && (s.location == "www.maoriplus.co.nz" || strings.HasPrefix(s.location, "www.maoriplus.co.nz/")) {
		return s.result("page", "", "moved")
	}
	if r := publicError(c, s); r.Status != "" {
		return r
	}
	return publicPage(c, s)
}

// The Brightcove error envelope can be a single object or an array. SPOTV
// specifically reads the first item; client_geo is a country, not an error.
func brightcove(c check, s sample, doc any) Result {
	if items, ok := doc.([]any); ok && len(items) > 0 {
		doc = items[0]
	} else if c.ID == "SpotvNow" {
		return Result{}
	}
	sub := scalar(doc, "error_subcode")
	if sub == "CLIENT_GEO" {
		cc := ""
		if c.ID == "SpotvNow" {
			cc = country(scalar(doc, "client_geo"))
		}
		return s.deny(cc)
	}
	if sub != "" || scalar(doc, "error_code") != "" {
		return s.result("unknown", "", "service_error")
	}
	if c.ID == "encoreTVB" && s.status == 200 {
		if id, err := strconv.ParseUint(scalar(doc, "account_id"), 10, 64); err == nil && id > 0 {
			return s.yes("")
		}
	}
	return Result{}
}

func publicError(c check, s sample) Result {
	body := strings.TrimSpace(s.text)
	if !strings.HasPrefix(body, "{") && !strings.HasPrefix(body, "[") {
		return Result{}
	}
	doc := document(body)
	if doc == nil {
		return s.missing()
	}
	switch c.ID {
	case "encoreTVB", "SpotvNow", "SKY_DE", "MaoriTV":
		if r := brightcove(c, s, doc); r.Status != "" {
			return r
		}
	case "Joyn", "EurosportRO", "NeonTV", "NLZIET", "VideoMarket", "Stan":
		// Never search a localization dictionary, diagnostic message, or
		// arbitrary nested property for a provider enum.
		if matchesServiceCode(doc, c.Deny) {
			if c.ID == "Stan" {
				return s.result("no", "", "proxy")
			}
			return s.deny("")
		}
	case "ofiii":
		if scalar(doc, "geo_blocked") == "true" || matchesServiceCode(doc, "geo_blocked") {
			return s.deny("")
		}
	}
	return s.missing()
}

func matchesServiceCode(doc any, want string) bool {
	if want == "" {
		return false
	}
	if scalar(doc, "code") == want || scalar(doc, "error.code") == want || scalar(doc, "error") == want {
		return true
	}
	root, _ := doc.(map[string]any)
	errs, _ := root["errors"].([]any)
	for _, v := range errs {
		if scalar(v, "code") == want || scalar(v, "extensions.code") == want {
			return true
		}
	}
	return false
}

// Read text nodes, not script bodies, attributes, hidden templates or comments.
// Only explicit notices count; a brand title proves page reachability at most.
func publicPage(c check, s sample) Result {
	if s.status == 200 && c.ID == "MathsSpot" && s.host == "now.gg" {
		return s.result("page", "", "moved")
	}
	z := html.NewTokenizer(strings.NewReader(s.text))
	var title string
	var skip string
	depth := 0
	inTitle := false
	nextData := false
	var verificationScript, visibleText bool
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			break
		}
		switch kind {
		case html.StartTagToken:
			name, attr := z.TagName()
			if skip != "" {
				if string(name) == skip {
					depth++
				}
				continue
			}
			switch tag := string(name); tag {
			case "title":
				inTitle = true
			case "script", "style", "template", "noscript", "textarea", "code", "pre":
				skip = tag
				depth = 1
				if tag == "script" && (c.ID == "TVer" || c.ID == "TrueID") {
					for attr {
						k, v, more := z.TagAttr()
						if c.ID == "TVer" && string(k) == "id" && string(v) == "__NEXT_DATA__" {
							nextData = true
						}
						if c.ID == "TrueID" && string(k) == "src" {
							path, _, _ := strings.Cut(string(v), "?")
							if path == "/_Incapsula_Resource" {
								verificationScript = true
							}
						}
						attr = more
					}
				}
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if skip != "" && string(name) == skip {
				depth--
				if depth == 0 {
					skip = ""
				}
			}
			if string(name) == "title" {
				inTitle = false
			}
		case html.TextToken:
			if skip != "" {
				continue
			}
			raw := z.Text()
			if len(raw) > 2048 {
				visibleText = true
				continue
			}
			line := strings.Join(strings.Fields(string(raw)), " ")
			if line == "" {
				continue
			}
			visibleText = true
			if inTitle && title == "" {
				title = strings.ToLower(line)
			}
			if c.Kind == "public" {
				if r := notice(c, s, line); r.Status != "" {
					return r
				}
			}
		}
	}
	// An otherwise empty TrueID interstitial is not a playable page.
	// Never fetch or execute the script. Ignore it on normal pages.
	if s.status == 200 && verificationScript && !visibleText && !s.truncated {
		return s.result("unknown", "", "challenge")
	}
	if s.status != 200 {
		return s.missing()
	}
	if c.ID == "MathsSpot" && strings.Contains(title, "now.gg mobile cloud") {
		return s.result("page", "", "moved")
	}
	if c.ID == "TVer" && nextData && strings.Contains(s.text, "tver.jp") && strings.Contains(s.text, "TVer") {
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

func notice(c check, s sample, line string) Result {
	normalized := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(line, ".")))
	switch c.ID {
	case "Stan":
		if line == "VPNDetected" {
			return s.result("no", "", "proxy")
		}
	case "SkyGo", "DMM":
		if normalized == c.Deny || strings.HasPrefix(normalized, c.Deny+" ") {
			return s.result("no", "", "refused")
		}
	case "EPIX":
		if strings.HasPrefix(normalized, "mgm+ is only available in the united states") {
			return s.deny("")
		}
	case "BahamutAnime":
		if oneOf(line, c.Deny) {
			return s.deny("")
		}
	case "NeonTV", "NLZIET", "VideoMarket", "ofiii", "TVer", "RakutenMagazine":
		if line == c.Deny {
			return s.deny("")
		}
	case "Fox", "7plus", "Wavve", "Tving", "GalaxyPlay", "MegogoTV", "VTVcab":
		if normalized == c.Deny || strings.HasSuffix(normalized, " is "+c.Deny) {
			return s.deny("")
		}
	}
	return Result{}
}
