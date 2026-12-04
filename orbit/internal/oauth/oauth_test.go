package oauth

import "testing"

func TestGoodRedirect(t *testing.T) {
	for u, want := range map[string]bool{
		"https://claude.ai/api/mcp/auth_callback": true,
		"http://localhost:6274/oauth/callback":    true,
		"http://127.0.0.1:9/cb":                   true,
		"http://evil.example/cb":                  false,
		"https://x.example/cb#frag":               false,
		"javascript:alert(1)":                     false,
		"https:///nohost":                         false,
	} {
		if goodRedirect(u) != want {
			t.Errorf("%s: want %v", u, want)
		}
	}
}
