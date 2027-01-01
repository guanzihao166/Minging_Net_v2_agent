package media

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type raiTransport struct {
	body, kind string
	size       int64
	read       int
	calls      int
}

func (tr *raiTransport) Read(p []byte) (int, error) {
	if tr.read == len(tr.body) {
		return 0, io.EOF
	}
	n := copy(p, tr.body[tr.read:])
	tr.read += n
	return n, nil
}
func (tr *raiTransport) Close() error { return nil }
func (tr *raiTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.calls++
	return &http.Response{Request: req, StatusCode: 200, ContentLength: tr.size, Header: http.Header{"Content-Type": {tr.kind}}, Body: tr}, nil
}
func TestRaiMetadataBoundary(t *testing.T) {
	var rai check
	for _, c := range checks {
		if c.ID == "RaiPlay" {
			rai = c
		}
	}
	if rai.URL != raiMetadataURL {
		t.Fatal("check reviewed metadata URL")
	}
	const deny = `<Mediapolis><url type="example"><![CDATA[https://example.invalid/no_available.mp4]]></url></Mediapolis>`
	const ok = `<Mediapolis><url>https://example.invalid/item</url></Mediapolis>`
	for _, tc := range []struct {
		name, body, kind, target, status, reason string
		maxRead                                  int
	}{
		{"mislabeled XML", deny, "video/mp4; charset=UTF-8", rai.URL, "no", "region", len(deny)},
		{"XML", ok, "text/xml", rai.URL, "yes", "signal", len(ok)},
		{"denial wins", strings.Replace(ok, "</Mediapolis>", "<url>no_available</url></Mediapolis>", 1), "video/mp4", rai.URL, "no", "region", raiMetadataMax},
		{"binary", "0000ftyp" + strings.Repeat("x", 700), "video/mp4", rai.URL, "unknown", "content", 16},
		{"large", deny + strings.Repeat(" ", raiMetadataMax), "video/mp4", rai.URL, "unknown", "content", 0},
		{"other endpoint", deny, "video/mp4", rai.URL + "&other=1", "unknown", "content", 0},
		{"audio", deny, "audio/mp4", rai.URL, "unknown", "content", 0},
		{"bad XML", "<Mediapolis><url>no_available", "video/mp4", rai.URL, "unknown", "parse", raiMetadataMax},
		{"wrong root", "<html><url>no_available</url></html>", "text/xml", rai.URL, "unknown", "parse", raiMetadataMax},
		{"no url", "<Mediapolis><text>no_available</text></Mediapolis>", "text/xml", rai.URL, "unknown", "parse", raiMetadataMax},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &raiTransport{body: tc.body, size: int64(len(tc.body)), kind: tc.kind}
			c := rai
			c.URL = tc.target
			r := probe(context.Background(), &http.Client{Transport: tr}, c, 4)
			if tr.calls != 1 || tr.read > tc.maxRead || r.Status != tc.status || r.Reason != tc.reason {
				t.Fatalf("calls=%d bytes=%d result=%+v", tr.calls, tr.read, r)
			}
		})
	}
}
