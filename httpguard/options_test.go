package httpguard

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestResolveClientIP(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.9:4000"
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	proxies := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	cases := []struct {
		name    string
		proxies []netip.Prefix
		trust   bool
		want    string
	}{
		{"ignores the header by default", nil, false, "203.0.113.9"},
		{"trusted proxy", proxies, false, "198.51.100.7"},
		{"left-most when forced", nil, true, "198.51.100.7"},
	}
	for _, tc := range cases {
		if got := ResolveClientIP(r, tc.proxies, tc.trust); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
