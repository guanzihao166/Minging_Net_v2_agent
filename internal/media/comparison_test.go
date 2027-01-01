package media

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// Operator-only smoke test. No client, listener, or controller endpoint.
func TestComparePublicIPv4(t *testing.T) {
	if os.Getenv("MEDIA_COMPARE_IPV4") != "1" {
		t.Skip("external public reference comparison disabled")
	}
	client := clientFor(4)
	defer client.CloseIdleConnections()
	ctx := context.Background()
	verify := func() {
		s := fetch(ctx, client, "GET", "https://www.cloudflare.com/cdn-cgi/trace", "trace")
		ip := captureText(s.text, `(?m)^ip=([0-9.]+)\r?$`)
		sum := sha256.Sum256([]byte(ip))
		if ip == "" || hex.EncodeToString(sum[:]) != os.Getenv("MEDIA_EXPECT_EXIT") {
			t.Fatalf("egress not verified: response=%d error=%s valid=%v", s.status, s.reason, ip != "")
		}
	}
	verify()
	for _, c := range checks {
		if !strings.Contains(" Netflix DisneyPlus HBOMax YouTube_Premium ChatGPT Gemini_location Google Claude Spotify Dazn TVBAnywhere Steam SlingTV AbemaTV_IPTest BGlobalSEA PrimeVideo_Region Tiktok iQYI_Region Copilot MYTV FOD Molotov BGlobalTH SBSonDemand KKTV KBSAmerican KBSDomestic FranceTV Channel10 NHKPlus Lemino AETV Radiko ZDF Binge ITVHUB KOCOWA DStv HamiVideo TataPlay KayoSports BBCiPLAYER BilibiliAnimeNew BGlobalID BGlobalVN Philo CanalPlus CWTV MoviStarPlus ABCiView Crunchyroll Niconico Sooka HotStar Sora Afreeca HuluJP meWATCH TubiTV AcornTV Sky_CH Amediateka Shudder PeacockTV CoupangPlay Docplay DirecTVGO NFLPlus NBATV PlutoTV RakutenTV SkyShowTime Viaplay SonyLiv DAnimeStore MyVideo BeinConnect MXPlayer Channel9 Channel4 FXNOW ProjectSekai PCRJP UMAJP AnimeFesta PandaTV Crackle CBCGem MolaTV YouTube_CDN ViuTV NowE wowow KPlus NaverTV Crave ClipTV TVer MathsSpot FuboTV Channel5 DiscoveryPlus DiscoveryPlusUK Telasa DMMTV LiTV RakutenTVJP unext RaiPlay BritBox ParamountPlus Eurosport HoyTV SkyGONZ ThreeNow StarhubTVPlus AISPlay Vidio beIN_Sports Zee5 TLCGO NBCTV FridayVideo videoland TrueID ", " "+c.ID+" ") {
			continue
		}
		r := probe(ctx, client, c, 4)
		t.Logf("%s %s %s %s %s %d", r.ID, r.Status, r.Code, r.Reason, r.Stage, r.HTTP)
	}
	verify()
}
