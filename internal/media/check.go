// Package media runs independent, read-only service checks. No shell, browser
// cookies, sign-in, media downloads or client-provided destinations.
package media

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

//go:embed checks.json
var spec []byte

type check struct{ ID, URL, Kind, Allow, Deny, Field string }

var checks = func() []check {
	var all []check
	if err := json.Unmarshal(spec, &all); err != nil {
		panic(err)
	}
	return all
}()

type Result struct {
	ID     string `json:"id"`
	Family int    `json:"family"`
	Status string `json:"status"`
	Code   string `json:"code,omitempty"`
}

type sample struct {
	status  int
	text    string
	headers string
	path    string
}

func fetch(ctx context.Context, client *http.Client, method, url string) sample {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return sample{}
	}
	req.Header.Set("User-Agent", "MingingNet/0.3.11 (regional availability check)")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return sample{}
	}
	defer resp.Body.Close()
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "video/") || strings.HasPrefix(resp.Header.Get("Content-Type"), "audio/") {
		return sample{}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 384<<10))
	if err != nil {
		return sample{}
	}
	var header strings.Builder
	for _, key := range []string{"X-Geo-Protection-System-Status", "X-Country", "Country-Code", "Location", "Set-Cookie"} {
		for _, v := range resp.Header.Values(key) {
			fmt.Fprintf(&header, "%s:%s\n", key, v)
		}
	}
	return sample{resp.StatusCode, string(data), header.String(), resp.Request.URL.EscapedPath()}
}

var (
	regionCode = regexp.MustCompile(`(?i)^[a-z]{2}$`)
	money      = regexp.MustCompile(`(?i)priceCurrency["']?[^A-Za-z]{0,20}(?:content=["'])?([a-z]{3})\b`)
	pop        = regexp.MustCompile(`(?i)=>\s*(?:[a-z0-9_-]+\.)?([a-z]{3})[0-9]+[a-z0-9-]*`)
)

func field(text, names string) string {
	if names == "" {
		return ""
	}
	for _, key := range strings.Split(names, ";") {
		re := regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])` + regexp.QuoteMeta(key) + `["'\\\s]*[:=]["'\\\s]*([a-z]{2}|[0-9]{2,3})(?:[^a-z0-9]|$)`)
		if capture := re.FindStringSubmatch(text); len(capture) > 0 {
			return strings.ToUpper(capture[1])
		}
	}
	return ""
}

func match(text, alternatives string) bool {
	if alternatives == "" {
		return false
	}
	for _, item := range strings.Split(strings.ToLower(alternatives), ";") {
		if strings.Contains(item, ":") {
			// Match complete field values, not e.g. code:0 in errorCode:012.
			key, value, _ := strings.Cut(item, ":")
			re := regexp.MustCompile(`(?:^|[^a-z0-9_])` + regexp.QuoteMeta(key) + `["'\\\s]*:["'\\\s]*` + regexp.QuoteMeta(value) + `(?:[^a-z0-9_]|$)`)
			if re.MatchString(text) {
				return true
			}
		} else if item != "" && strings.Contains(text, item) {
			return true
		}
	}
	return false
}
func (s sample) blocked() bool {
	if s.status == 429 || s.status >= 500 || s.status == 0 {
		return true
	}
	lower := strings.ToLower(s.text)
	return strings.Contains(lower, "<title>just a moment") || strings.Contains(lower, "cf-chl-") || strings.Contains(lower, "<title>access denied") || strings.Contains(lower, "<title>captcha")
}

// "page" never means playback is unlocked. Only explicit signals and the
// status-code probes are classified as a positive availability indication.
func classify(c check, s sample) (string, string) {
	if s.status == 0 {
		return "network", ""
	}
	if s.status == 451 {
		return "no", ""
	}
	if s.blocked() {
		return "unknown", ""
	}
	status := strconv.Itoa(s.status)
	if c.Kind == "http" || c.Kind == "head" {
		if match(status, c.Deny) {
			return "no", ""
		}
		if match(status, c.Allow) {
			return "page", ""
		}
		return "unknown", ""
	}
	text := strings.ToLower(s.text + "\n" + s.headers + "\n" + s.path)
	code := field(text, c.Field)
	if c.Kind == "bili" {
		switch code {
		case "86":
			return "yes", "CN"
		case "886":
			return "yes", "TW"
		case "852":
			return "yes", "HK"
		case "853":
			return "yes", "MO"
		}
		if code != "" {
			return "no", ""
		}
	}
	if !regionCode.MatchString(code) {
		code = ""
	}
	if match(text, c.Deny) || match(text, "not available in your country;not available in your region;unsupported_country;geo_restricted;country_not_supported") {
		return "no", code
	}
	allowed := match(text, c.Allow)
	if c.Kind == "signal" || c.Kind == "header" || c.Kind == "public" {
		if allowed {
			return "yes", code
		}
	}
	if s.status < 200 || s.status >= 400 {
		return "unknown", code
	}
	switch c.Kind {
	case "netflix":
		cc := field(text, "requestCountry;countryCode")
		if x := regexp.MustCompile(`(?i)requestcountry.{0,80}?"id"\s*:\s*"([a-z]{2})"`).FindStringSubmatch(text); len(x) > 0 {
			cc = strings.ToUpper(x[1])
		}
		if !regionCode.MatchString(cc) {
			cc = ""
		}
		if strings.Contains(text, "og:video") {
			return "yes", cc
		}
		if strings.Contains(text, "netflix.reactcontext") && cc != "" {
			return "partial", cc
		}
	case "youtube":
		if allowed || code != "" {
			return "yes", code
		}
	case "country":
		if code != "" {
			if code == c.Allow {
				return "yes", code
			}
			return "no", code
		}
	case "territory":
		if code == "CN" && c.ID == "Tiktok" {
			return "partial", code
		}
		if code != "" {
			return "info", code
		}
	case "openai", "page":
		if allowed && s.status == 200 {
			return "page", code
		}
	case "currency":
		if m := money.FindStringSubmatch(s.text); len(m) > 0 {
			return "info", strings.ToUpper(m[1])
		}
	case "cdn":
		if m := pop.FindStringSubmatch(s.text); len(m) > 0 {
			return "info", strings.ToUpper(m[1])
		}
	case "wiki":
		var account struct {
			Query struct {
				UserInfo struct {
					BlockID int
					Rights  []string
				}
			}
		}
		if json.Unmarshal([]byte(s.text), &account) == nil {
			u := account.Query.UserInfo
			if u.BlockID > 0 {
				return "no", ""
			}
			for _, v := range u.Rights {
				if v == "edit" {
					return "yes", ""
				}
			}
		}
	}
	if code != "" {
		return "info", code
	}
	return "unknown", ""
}

func probe(ctx context.Context, client *http.Client, c check, family int) Result {
	method := "GET"
	if c.Kind == "head" || c.Kind == "header" {
		method = "HEAD"
	}
	status, code := classify(c, fetch(ctx, client, method, c.URL))
	if c.Kind == "netflix" {
		other, cc := classify(c, fetch(ctx, client, "GET", "https://www.netflix.com/title/70143836"))
		if other == "yes" || (status != "yes" && other == "partial") {
			status = other
		}
		if code == "" {
			code = cc
		}
	}
	if c.Kind == "openai" && status == "page" {
		trace := fetch(ctx, client, "GET", c.URL+"cdn-cgi/trace")
		if trace.status == 200 {
			code = field(trace.text, "loc")
			if !regionCode.MatchString(code) {
				code = ""
			}
		}
	}
	return Result{ID: c.ID, Family: family, Status: status, Code: code}
}
