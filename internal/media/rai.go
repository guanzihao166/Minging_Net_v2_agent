package media

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// This fixed metadata endpoint sends Mediapolis XML as video/mp4 with
// parameters. Never relax the general media filter or follow a returned URL.
const raiMetadataURL = "https://mediapolisvod.rai.it/relinker/relinkerServlet.htm?cont=VxXwi7UcqjApssSlashbjsAghviAeeqqEEqualeeqqEEqual&output=64"
const raiMetadataMax = 8192

func raiMetadata(s sample, resp *http.Response) sample {
	s.reason = "content"
	if s.status != http.StatusOK || s.redirected || resp.Request.URL.String() != raiMetadataURL ||
		resp.ContentLength < 16 || resp.ContentLength > raiMetadataMax {
		return s
	}
	var prefix [16]byte
	if _, err := io.ReadFull(resp.Body, prefix[:]); err != nil {
		s.reason = networkReason(err)
		return s
	}
	lead := bytes.TrimSpace(bytes.TrimPrefix(prefix[:], []byte{0xef, 0xbb, 0xbf}))
	if !bytes.HasPrefix(lead, []byte("<Mediapolis")) && !bytes.HasPrefix(lead, []byte("<?xml ")) {
		return s
	}
	rest, err := io.ReadAll(io.LimitReader(resp.Body, resp.ContentLength-int64(len(prefix))+1))
	if err != nil {
		s.reason = networkReason(err)
		return s
	}
	if int64(len(prefix)+len(rest)) != resp.ContentLength {
		return s
	}
	s.text = strings.TrimPrefix(string(prefix[:])+string(rest), "\ufeff")
	s.reason = ""
	return s
}

func raiPlay(s sample) Result {
	if s.truncated || s.status != 200 || len(s.text) > raiMetadataMax {
		return s.missing()
	}
	var meta struct {
		XMLName xml.Name `xml:"Mediapolis"`
		URLs    []string `xml:"url"`
	}
	if xml.Unmarshal([]byte(s.text), &meta) != nil {
		return s.missing()
	}
	valid := false
	for _, raw := range meta.URLs {
		raw = strings.TrimSpace(raw)
		if strings.Contains(raw, "no_available") {
			return s.deny("")
		}
		u, err := url.Parse(raw)
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil {
			valid = true
		}
	}
	if valid {
		return s.yes("")
	}
	return s.missing()
}
