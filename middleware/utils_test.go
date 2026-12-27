package middleware_test

import (
	"net/http"
	"testing"

	"github.com/jkoelker/schwab-proxy/middleware"
)

const (
	testClientIP     = "192.168.1.100"
	testRemoteAddr   = "10.0.0.1:12345"
	testForwardedFor = "X-Forwarded-For"
)

func TestGetRealIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		headers    map[string]string
		remoteAddr string
		expected   string
	}{
		{
			name:       "X-Real-IP present",
			headers:    map[string]string{"X-Real-IP": testClientIP},
			remoteAddr: testRemoteAddr,
			expected:   testClientIP,
		},
		{
			name:       "X-Forwarded-For single IP",
			headers:    map[string]string{testForwardedFor: testClientIP},
			remoteAddr: testRemoteAddr,
			expected:   testClientIP,
		},
		{
			name:       "X-Forwarded-For multiple IPs",
			headers:    map[string]string{testForwardedFor: "192.168.1.100, 10.0.0.2, 10.0.0.3"},
			remoteAddr: testRemoteAddr,
			expected:   testClientIP,
		},
		{
			name:       "CF-Connecting-IP present",
			headers:    map[string]string{"Cf-Connecting-Ip": testClientIP},
			remoteAddr: testRemoteAddr,
			expected:   testClientIP,
		},
		{
			name:       "True-Client-IP present",
			headers:    map[string]string{"True-Client-Ip": testClientIP},
			remoteAddr: testRemoteAddr,
			expected:   testClientIP,
		},
		{
			name:       "No headers - RemoteAddr with port",
			headers:    map[string]string{},
			remoteAddr: "192.168.1.100:12345",
			expected:   testClientIP,
		},
		{
			name:       "No headers - RemoteAddr without port",
			headers:    map[string]string{},
			remoteAddr: testClientIP,
			expected:   testClientIP,
		},
		{
			name: "Priority: X-Real-IP over others",
			headers: map[string]string{
				"X-Real-IP":        testClientIP,
				testForwardedFor:   "10.0.0.100",
				"Cf-Connecting-Ip": "172.16.0.100",
			},
			remoteAddr: testRemoteAddr,
			expected:   testClientIP,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			req := &http.Request{
				Header:     http.Header{},
				RemoteAddr: test.remoteAddr,
			}

			for key, value := range test.headers {
				req.Header.Set(key, value)
			}

			got := middleware.GetRealIP(req)
			if got != test.expected {
				t.Errorf("GetRealIP() = %v, want %v", got, test.expected)
			}
		})
	}
}
