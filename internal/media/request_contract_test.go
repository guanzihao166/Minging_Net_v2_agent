package media

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// Replaying verdicts alone would not catch a detector that parses the right
// fields but fetches the wrong URL, skips a title, or probes a different API.
func TestPriorityRequestContracts(t *testing.T) {
	catalog := map[string]check{}
	for _, c := range checks {
		catalog[c.ID] = c
	}
	for id, want := range map[string][]string{
		"Netflix": {
			"GET https://www.netflix.com/title/81280792 title1",
			"GET https://www.netflix.com/title/70143836 title2",
		},
		"DisneyPlus":      {"GET https://www.disneyplus.com/ market"},
		"HBOMax":          {"GET https://www.hbomax.com/ market"},
		"YouTube_Premium": {"GET https://www.youtube.com/premium premium"},
		"ChatGPT": {
			"HEAD https://chatgpt.com/ headers",
			"GET https://ios.chat.openai.com/ mobile",
			"GET https://chatgpt.com/cdn-cgi/trace trace",
		},
		"Gemini_location": {"POST https://gemini.google.com/_/BardChatUi/data/batchexecute api"},
		"videoland":       {"POST https://api.videoland.com/subscribe/videoland-account/graphql api"},
		"TrueID":          {"GET https://movie.trueid.net/ api"},
	} {
		t.Run(id, func(t *testing.T) {
			var calls []string
			runDetector(catalog[id], func(method, target, stage string) sample {
				calls = append(calls, method+" "+target+" "+stage)
				if stage == "headers" {
					return sample{status: 302, location: "/home"}
				}
				return sample{status: 200}
			})
			if !slices.Equal(calls, want) {
				t.Fatalf("got %v, want %v", calls, want)
			}
		})
	}
}

type redirectQuery struct{ calls int }

func (q *redirectQuery) RoundTrip(req *http.Request) (*http.Response, error) {
	q.calls++
	return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"/changed"}},
		Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
}

func TestVideolandNoQueryReplay(t *testing.T) {
	tr := &redirectQuery{}
	client := &http.Client{Transport: tr}
	result := fetch(context.Background(), client, "POST", videolandURL, "api")
	if result.status != 307 || tr.calls != 1 {
		t.Fatal("unexpected redirect behavior", result.status, tr.calls)
	}
	if s := fetch(context.Background(), client, "POST", videolandURL+"?extra", "api"); s.reason != "content" || tr.calls != 1 {
		t.Fatal("accepted unlisted query address")
	}
}
