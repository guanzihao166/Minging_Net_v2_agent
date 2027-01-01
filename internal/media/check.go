// Package media observes public service metadata. No shell, logins, persistent
// cookies, media playback, or caller-controlled destinations.
package media

import (
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

//go:embed checks.json
var spec []byte

type check struct{ ID, URL, Kind, Allow, Deny, Field, Region string }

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
	Reason string `json:"reason,omitempty"`
	HTTP   int    `json:"http,omitempty"`
	Stage  string `json:"stage,omitempty"`
}

type sample struct {
	status                                    int
	text, path, location, reason, stage, host string
	header                                    http.Header
	redirected, truncated                     bool
}

func (s sample) result(status, code, why string) Result {
	return Result{Status: status, Code: code, Reason: why, HTTP: s.status, Stage: s.stage}
}
func (s sample) deny(cc string) Result { return s.result("no", cc, "region") }
func (s sample) yes(cc string) Result  { return s.result("yes", cc, "signal") }
func (s sample) info(cc string) Result {
	if cc == "" {
		return s.missing()
	}
	return s.result("info", cc, "location")
}
func (s sample) missing() Result {
	switch {
	case s.status == 404 || s.status == 405 || s.status == 410:
		return s.result("unknown", "", "endpoint")
	case s.status == 401 || s.status == 403:
		return s.result("unknown", "", "blocked")
	case s.status >= 300 && s.status < 400:
		return s.result("unknown", "", "redirect")
	case s.status >= 400:
		return s.result("unknown", "", "http")
	case s.truncated:
		return s.result("unknown", "", "truncated")
	}
	return s.result("unknown", "", "parse")
}
func (s sample) failure() Result {
	if s.reason != "" {
		if s.reason == "content" {
			return s.result("unknown", "", s.reason)
		}
		return s.result("network", "", s.reason)
	}
	switch s.status {
	case 0:
		return s.result("network", "", "connect")
	case 451:
		return s.deny("")
	case 429:
		return s.result("unknown", "", "rate_limit")
	case 410:
		return s.result("invalid", "", "endpoint")
	}
	if s.status >= 500 {
		return s.missing()
	}
	head := strings.ToLower(s.text[:min(len(s.text), 32768)])
	if s.header.Get("Cf-Mitigated") == "challenge" || strings.Contains(head, "<title>just a moment") || strings.Contains(head, "cf-chl-") || strings.Contains(head, "<title>captcha") || strings.Contains(head, "<title>access denied") {
		return s.result("unknown", "", "challenge")
	}
	return Result{}
}

func networkReason(err error) string {
	var n net.Error
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &n) && n.Timeout():
		return "timeout"
	case errors.Is(err, errNoAAAA):
		return "no_aaaa"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &cert) || errors.As(err, &record) || strings.Contains(err.Error(), "tls:"):
		return "tls"
	default:
		return "connect"
	}
}

const (
	googleRPC    = "/_/BardChatUi/data/batchexecute"
	geminiURL    = "https://gemini.google.com" + googleRPC
	bardURL      = "https://bard.google.com" + googleRPC
	daznURL      = "https://startup.core.indazn.com/misl/v5/Startup"
	tiktokURL    = "https://www.tiktok.com/passport/web/store_region/"
	videolandURL = "https://api.videoland.com/subscribe/videoland-account/graphql"
)

func postBody(target string) (string, string) {
	switch target {
	case videolandURL:
		return `{"operationName":"IsOnboardingGeoBlocked","query":"query IsOnboardingGeoBlocked { isOnboardingGeoBlocked }","variables":{}}`, "application/json"
	case geminiURL, bardURL:
		return `f.req=[[["K4WWud","[[0],[\"en-US\"]]",null,"generic"]]]`, "application/x-www-form-urlencoded"
	case daznURL:
		return `{"LandingPageKey":"generic","Languages":"zh-CN,zh,en","Platform":"web","PlatformAttributes":{},"Manufacturer":"","PromoCode":"","Version":"2"}`, "application/json"
	case "https://www.litv.tv/api/watch/get-urls-no-auth":
		return `{"AssetId":"iNEWS","MediaType":"channel"}`, "application/json"
	case "https://api.beacon.dmm.com/v1/streaming/start":
		return `{"content_id":"11uvjcm4fw2wdu7drtd1epnvz","content_type_detail":"VOD_SVOD","player_name":"dmmtv_browser","player_version":"0.0.0","purchase_product_id":null}`, "application/x-www-form-urlencoded"
	case "https://mapi.wowow.co.jp/api/v1/playback/auth":
		return `{"meta_id":81174}`, "application/json"
	case "https://api.viu.now.com/p8/3/getLiveURL":
		return `{"contentId":"099","contentType":"Channel","channelno":"099","mode":"prod","deviceType":"ANDROID_WEB"}`, "application/json"
	case "https://webapi.mytv.vn/api/v1/movie/138546/play":
		return "partition=1", "application/x-www-form-urlencoded"
	case "https://if.lemino.docomo.ne.jp/v1/user/delivery/watch/ready", tiktokURL:
		return "", "application/x-www-form-urlencoded"
	}
	return "", ""
}
func fetch(ctx context.Context, client *http.Client, method, target, stage string) sample {
	s := sample{stage: stage}
	var body io.Reader
	var content string
	if method == "POST" {
		data, ct := postBody(target)
		if ct == "" {
			s.reason = "content"
			return s
		}
		body, content = strings.NewReader(data), ct
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil || !destination(req.URL) {
		s.reason = "content"
		return s
	}
	if content != "" {
		req.Header.Set("Content-Type", content)
	}
	req.Header.Set("User-Agent", "MingingNet/0.3.21 (regional availability check)")
	lang := "en-US"
	if stage == "premium" {
		lang = "en"
	}
	// As upstream, do not force the US locale on title and startup requests.
	if stage != "title1" && stage != "title2" && target != daznURL {
		req.Header.Set("Accept-Language", lang)
	}
	// Capture the first hop even when net/http follows a same-site redirect.
	clone := *client
	// DAZN returns different startup responses on HTTP/1.1 and HTTP/2.
	// Match curl ALPN negotiation without changing DNS or redirect policy.
	if target == daznURL {
		if tr, ok := client.Transport.(*http.Transport); ok {
			cfg := tr.Clone()
			cfg.ForceAttemptHTTP2 = true
			clone.Transport = cfg
			defer cfg.CloseIdleConnections()
		}
	}
	follow := clone.CheckRedirect
	clone.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		s.redirected = true
		if method == "POST" || stage == "headers" || follow == nil {
			return http.ErrUseLastResponse
		}
		return follow(r, via)
	}
	resp, err := clone.Do(req)
	if err != nil {
		s.reason = networkReason(err)
		return s
	}
	defer resp.Body.Close()
	s.host = resp.Request.URL.Hostname()
	s.status, s.header, s.path = resp.StatusCode, resp.Header, resp.Request.URL.EscapedPath()
	if loc, err := url.Parse(resp.Header.Get("Location")); err == nil {
		s.location = loc.Hostname() + loc.EscapedPath()
	}
	// The reference tests the suffix of TikTok's effective URL, not just
	// its path. Query data stays local to this sample, never in Result.
	if target == "https://www.tiktok.com/" {
		s.path = resp.Request.URL.RequestURI()
	}
	// A CDN may serve HEAD even when the manifest GET fails. Read only
	// the GET status and headers; never consume a playlist or media body.
	if method == "HEAD" || strings.HasSuffix(req.URL.Path, ".mpd") || strings.HasSuffix(req.URL.Path, ".m3u8") {
		return s
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if mediaType, _, _ := strings.Cut(ct, ";"); target == raiMetadataURL && strings.TrimSpace(mediaType) == "video/mp4" {
		return raiMetadata(s, resp)
	}
	if strings.HasPrefix(ct, "video/") || strings.HasPrefix(ct, "audio/") {
		s.reason = "content"
		return s
	}
	limit := int64(512 << 10)
	switch stage {
	case "title1", "title2", "premium", "market", "territory":
		limit = 4 << 20
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		s.reason = networkReason(err)
		return s
	}
	s.truncated = int64(len(data)) > limit
	s.text = string(data[:min(int64(len(data)), limit)])
	return s
}

var regionCode = regexp.MustCompile(`^[A-Za-z]{2}$`)

func country(v string) string {
	if regionCode.MatchString(v) {
		return strings.ToUpper(v)
	}
	return ""
}
func captureText(text, pattern string) string {
	if m := regexp.MustCompile(pattern).FindStringSubmatch(text); len(m) > 1 {
		return m[1]
	}
	return ""
}

// Inline configuration is not necessarily a JSON document. Require an
// exact property name and a complete ISO value, never a substring of a key.
func inlineCountry(text, key string) string {
	return country(captureText(text, `(?:^|[^a-zA-Z0-9_])`+regexp.QuoteMeta(key)+`["'\\\s]*[:=]["'\\\s]*([A-Za-z]{2})(?:[^A-Za-z0-9]|$)`))
}
func (s sample) cookieRegion(key string) string {
	for _, c := range (&http.Response{Header: s.header}).Cookies() {
		if c.Name == key {
			return country(strings.Split(c.Value, ",")[0])
		}
	}
	return ""
}
func probe(ctx context.Context, client *http.Client, c check, family int) Result {
	r := runDetector(c, func(method, target, stage string) sample { return fetch(ctx, client, method, target, stage) })
	r.ID, r.Family = c.ID, family
	return r
}

type request func(method, target, stage string) sample

func runDetector(c check, get request) Result {
	switch c.Kind {
	case "retired", "invalid":
		return Result{Status: c.Kind, Reason: c.Kind}
	}
	switch c.ID {
	case "Netflix":
		a := get("GET", c.URL, "title1")
		b := get("GET", "https://www.netflix.com/title/70143836", "title2")
		return netflix(a, b)
	case "ChatGPT", "Sora":
		return openAI(c, get)
	case "Copilot":
		return copilot(c, get)
	case "Tiktok":
		return tiktok(c, get)
	case "Viaplay":
		return viaplay(c, get)
	case "HotStar":
		return hotstar(c, get)
	}
	method, stage := "GET", "page"
	switch c.Kind {
	case "head", "header":
		method = "HEAD"
	case "json", "country", "public_json":
		stage = "api"
	}
	switch c.ID {
	case "Gemini_location", "Google", "Dazn", "Lemino", "MYTV", "ViuTV", "wowow", "DMMTV", "LiTV", "videoland":
		method, stage = "POST", "api"
	case "Wikipedia_Editable", "BilibiliAnimeNew", "TVBAnywhere", "ABCiView", "BBCiPLAYER", "meWATCH", "Crave":
		stage = "api"
	case "DisneyPlus", "HBOMax":
		stage = "market"
	case "YouTube_Premium":
		stage = "premium"
	case "PrimeVideo_Region":
		stage = "territory"
	case "SkyShowTime":
		stage = "headers"
	case "iQYI_Region", "Eurosport", "Crackle", "CoupangPlay":
		method, stage = "HEAD", "headers"
	}
	return evaluate(c, get(method, c.URL, stage))
}
