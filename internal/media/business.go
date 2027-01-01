package media

import "strings"

// Only accept fields at known paths. Do not promote arbitrary nested metadata,
// server error pages, generic 401/403 responses or empty objects to a pass.
func businessDecision(c check, s sample, doc any, value, cc string) Result {
	switch c.ID {
	case "videoland":
		// This fixed anonymous query repeatedly returned an empty 404 on
		// both transports. Archive the endpoint for this round, not the
		// platform. A GraphQL error or null is not a geographic decision.
		if s.status == 404 && !s.truncated && strings.TrimSpace(s.text) == "" {
			return s.result("invalid", "", "endpoint")
		}
		if s.status != 200 || s.truncated {
			return s.missing()
		}
		obj, _ := doc.(map[string]any)
		if field := obj["errors"]; field != nil {
			if errs, ok := field.([]any); !ok || len(errs) != 0 {
				return s.result("unknown", "", "service_error")
			}
		}
		data, _ := obj["data"].(map[string]any)
		blocked, ok := data["isOnboardingGeoBlocked"].(bool)
		if !ok {
			return s.missing()
		}
		if blocked {
			return s.deny("")
		}
		return s.yes("")
	case "Channel5":
		// The reference treats code 4003 as a positive, including an HTTP 403.
		if s.status == 200 || s.status == 403 {
			if value == "4003" {
				return s.result("yes", "", "http_rule")
			}
			if value != "" {
				return s.result("no", "", "http_rule")
			}
		}
		return s.missing()
	case "DiscoveryPlus", "DiscoveryPlusUK":
		if s.status != 200 {
			return s.missing()
		}
		if nested := country(scalar(doc, "data.attributes.currentLocationTerritory")); nested != "" {
			cc = nested
		}
		if cc == "" {
			return s.missing()
		}
		if strings.EqualFold(cc, c.Allow) {
			return s.yes(cc)
		}
		return s.deny(cc)
	case "ESPNPlus":
		if loc, flag := disneySignal(s.text); flag != nil {
			if !*flag || loc != "US" {
				return s.deny(loc)
			}
			if s.status == 200 {
				return s.yes(loc)
			}
		}
		return s.missing()
	case "DMMTV":
		// Denial wins if the response contains conflicting structured signals.
		blockStatus := scalar(doc, "block_status")
		unauthorized := value == "UNAUTHORIZED" || blockStatus == "UNAUTHORIZED"
		if value == "FOREIGN" || blockStatus == "FOREIGN" {
			return s.deny("")
		}
		if obj, ok := doc.(map[string]any); ok {
			if errors, ok := obj["errors"].([]any); ok {
				for _, entry := range errors {
					switch scalar(entry, "code") {
					case "FOREIGN":
						return s.deny("")
					case "UNAUTHORIZED":
						unauthorized = true
					}
				}
			}
		}
		if unauthorized && (s.status == 200 || s.status == 401 || s.status == 403) {
			return s.result("yes", "", "http_rule")
		}
	case "Telasa":
		status := scalar(doc, "status.type")
		sub := scalar(doc, "status.subtype")
		if value == "IPLocationNotAllowed" || status == "IPLocationNotAllowed" || sub == "IPLocationNotAllowed" || scalar(doc, "error.type") == "IPLocationNotAllowed" || scalar(doc, "result.type") == "IPLocationNotAllowed" {
			return s.deny("")
		}
		if sub == "InvalidDeviceID" {
			return s.result("unknown", "", "blocked")
		}
		if s.status == 200 && (status == "OK" || scalar(doc, "result.type") == "OK") {
			return s.yes("")
		}
	case "unext":
		if obj, ok := doc.(map[string]any); ok {
			if errors, ok := obj["errors"].([]any); ok {
				for _, entry := range errors {
					if scalar(entry, "extensions.code") == "CSRF_ERROR" {
						return s.result("unknown", "", "blocked")
					}
				}
			}
		}
		status := scalar(doc, "data.getPlaylistUrl.resultStatus")
		if status == "467" || value == "467" {
			return s.deny("")
		}
		if s.status == 200 && (status == "475" || status == "200") {
			return s.yes("")
		}
	case "RakutenTVJP", "LiTV":
		if c.ID == "LiTV" && s.status == 404 && strings.Contains(strings.ToLower(s.text), "<html") && strings.Contains(strings.ToLower(s.text), "noindex") && strings.Contains(strings.ToLower(s.text), "not found") {
			return s.result("invalid", "", "endpoint")
		}
		if s.status == 403 && oneOf(value, c.Allow) {
			return s.result("yes", "", "http_rule")
		}
	}
	return Result{}
}

// Public endpoints sometimes return provider objects instead of the normal
// landing page. Only exact platform fields can promote those to a decision.
// A branded HTML response alone is never evidence of playback.
func providerSignal(c check, s sample) Result {
	switch c.ID {
	case "Fox", "ofiii", "7plus", "Wavve", "RakutenMagazine":
		if s.status == 403 {
			return s.result("no", "", "refused")
		}
	case "NetflixCDN":
		if s.status == 200 {
			if obj, ok := document(s.text).(map[string]any); ok {
				if targets, ok := obj["targets"].([]any); ok && len(targets) > 0 {
					return s.info(country(scalar(targets[0], "location.country")))
				}
			}
		}
	case "VTVcab", "GalaxyPlay", "MegogoTV", "TVer", "Tving":
		doc := document(s.text)
		if doc == nil {
			return Result{}
		}
		code := scalar(doc, "code")
		positive := false
		switch c.ID {
		case "VTVcab":
			if code == "4006" {
				return s.deny("")
			}
			positive = code == "0"
		case "GalaxyPlay":
			if code == "495" {
				return s.deny("")
			}
			positive = code == "200"
		case "MegogoTV":
			status := scalar(doc, "status")
			if status == "502" {
				return s.deny("")
			}
			positive = status == "0"
		case "TVer":
			if scalar(doc, "geoblocked") == "true" {
				return s.deny("")
			}
			if code == "403" {
				return s.result("no", "", "refused")
			}
			positive = scalar(doc, "project_id") != ""
		case "Tving":
			if scalar(doc, "error") == "region" {
				return s.deny("")
			}
			positive = scalar(doc, "play") == "true"
		}
		if positive && s.status == 200 {
			return s.yes("")
		}
	}
	return Result{}
}
