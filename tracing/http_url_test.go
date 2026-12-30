package tracing

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Spans carry the normalized URL in http.url / http.path, which trace backends
// group on, and the exact request URL in url.full.
func TestHTTPURLAttributes(t *testing.T) {
	attrs := httpURLAttributes("https", "api.example.com",
		"/orgs/42/message?sessionId=123e4567-e89b-12d3-a456-426614174000&status=Busy")

	got := map[string]string{}
	for _, a := range attrs {
		got[string(a.Key)] = a.Value.AsString()
	}
	assert.Equal(t, "https://api.example.com/orgs/{id}/message", got["http.url"])
	assert.Equal(t, "/orgs/{id}/message", got["http.path"])
	assert.Equal(t, "https://api.example.com/orgs/42/message?sessionId=123e4567-e89b-12d3-a456-426614174000&status=Busy", got["url.full"])
}

// An HTTP/2 request whose :path header was not decoded names only where it
// went; no made-up path.
func TestHTTPURLAttributesWithoutPath(t *testing.T) {
	attrs := httpURLAttributes("http", "10.0.0.1:8080", "")

	got := map[string]string{}
	for _, a := range attrs {
		got[string(a.Key)] = a.Value.AsString()
	}
	assert.Equal(t, "http://10.0.0.1:8080", got["http.url"])
	assert.Equal(t, "http://10.0.0.1:8080", got["url.full"])
	assert.NotContains(t, got, "http.path")
}
