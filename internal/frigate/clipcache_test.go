package frigate

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tarazel/beacon-gateway/internal/config"
)

// fakeFFmpeg puts stand-ins for ffmpeg and ffprobe on PATH. A "clip" is a text
// file holding its duration in seconds: ffprobe prints it and ffmpeg copies it.
func fakeFFmpeg(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	for name, script := range map[string]string{
		"ffprobe": `#!/bin/sh
for a in "$@"; do last="$a"; case "$a" in *codec_name*) echo h264; exit 0;; esac; done
cat "$last"
`,
		"ffmpeg": `#!/bin/sh
while [ $# -gt 0 ]; do
	if [ "$1" = "-i" ]; then in="$2"; fi
	last="$1"; shift
done
cat "$in" > "$last"
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// clipServer serves whatever duration is currently set, as Frigate does while an
// event's recordings are still being saved. An empty value means no footage.
type clipServer struct {
	body    atomic.Value
	fetches atomic.Int32
}

func newClipServer(t *testing.T, body string) (*Client, *clipServer) {
	t.Helper()
	fakeFFmpeg(t)
	s := &clipServer{}
	s.body.Store(body)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fetches.Add(1)
		b := s.body.Load().(string)
		if b == "" {
			http.Error(w, "No recordings found", http.StatusBadRequest)
			return
		}
		io.WriteString(w, b)
	}))
	t.Cleanup(srv.Close)
	return NewClient(config.Frigate{BaseURL: srv.URL}), s
}

// endedAgo is a 20 second event that ended d ago.
func endedAgo(d time.Duration) ClipSpan {
	end := time.Now().Add(-d)
	return ClipSpan{Start: end.Add(-20 * time.Second), End: &end}
}

func ensure(t *testing.T, c *Client, dir string, span ClipSpan) (name, body string) {
	t.Helper()
	path, err := c.EnsureCachedClip(context.Background(), "evt", dir, span)
	if err != nil {
		t.Fatalf("EnsureCachedClip: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Base(path), strings.TrimSpace(string(b))
}

func age(t *testing.T, path string, d time.Duration) {
	t.Helper()
	then := time.Now().Add(-d)
	if err := os.Chtimes(path, then, then); err != nil {
		t.Fatal(err)
	}
}

func TestClipOfUnsettledEventIsNotKept(t *testing.T) {
	for name, span := range map[string]ClipSpan{
		"in progress": {Start: time.Now().Add(-10 * time.Second)},
		"just ended":  endedAgo(time.Second),
	} {
		t.Run(name, func(t *testing.T) {
			c, srv := newClipServer(t, "12")
			dir := t.TempDir()

			if file, body := ensure(t, c, dir, span); file != "evt.partial.mp4" || body != "12" {
				t.Fatalf("got %s %q, want a temporary clip", file, body)
			}
			// Reused within one playback.
			srv.body.Store("20")
			if _, body := ensure(t, c, dir, span); body != "12" || srv.fetches.Load() != 1 {
				t.Fatalf("temporary clip was rebuilt early: %q after %d fetches", body, srv.fetches.Load())
			}
			// Rebuilt once it has aged.
			age(t, filepath.Join(dir, "evt.partial.mp4"), provisionalClipTTL+time.Second)
			if _, body := ensure(t, c, dir, span); body != "20" {
				t.Fatalf("temporary clip not rebuilt: %q", body)
			}
			if _, err := os.Stat(filepath.Join(dir, "evt.mp4")); !os.IsNotExist(err) {
				t.Fatalf("an unsettled clip was kept: %v", err)
			}
		})
	}
}

func TestSettledClipIsKeptAndReplacesTemporary(t *testing.T) {
	c, srv := newClipServer(t, "12")
	dir := t.TempDir()
	ensure(t, c, dir, endedAgo(time.Second))

	srv.body.Store("24")
	span := endedAgo(clipSettleDelay + time.Second)
	for range 2 {
		if file, body := ensure(t, c, dir, span); file != "evt.mp4" || body != "24" {
			t.Fatalf("got %s %q", file, body)
		}
	}
	if srv.fetches.Load() != 2 {
		t.Fatalf("kept clip fetched again: %d fetches", srv.fetches.Load())
	}
	if _, err := os.Stat(filepath.Join(dir, "evt.partial.mp4")); !os.IsNotExist(err) {
		t.Fatalf("temporary clip left behind: %v", err)
	}
}

func TestClipSavedTooEarly(t *testing.T) {
	cases := []struct {
		name, cached, upstream, want string
	}{
		{"longer copy replaces it", "12", "24", "24"},
		{"expired footage keeps it", "12", "", "12"},
		{"partly expired footage keeps it", "12", "5", "12"},
		{"absurdly long copy is rejected", "12", "4200", "12"},
		{"absurdly long cache is replaced", "4200", "24", "24"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newClipServer(t, tc.upstream)
			dir := t.TempDir()
			path := filepath.Join(dir, "evt.mp4")
			if err := os.WriteFile(path, []byte(tc.cached), 0o644); err != nil {
				t.Fatal(err)
			}
			span := endedAgo(time.Hour)
			age(t, path, time.Hour-time.Second) // saved a second after the event ended

			if file, body := ensure(t, c, dir, span); file != "evt.mp4" || body != tc.want {
				t.Fatalf("got %s %q, want %q", file, body, tc.want)
			}
			left, _ := filepath.Glob(filepath.Join(dir, "*"))
			if len(left) != 1 {
				t.Fatalf("stray files: %v", left)
			}
		})
	}
}

// A copy that can't be improved is checked once; a failed fetch is retried.
func TestClipRefreshRetries(t *testing.T) {
	c, srv := newClipServer(t, "")
	dir := t.TempDir()
	path := filepath.Join(dir, "evt.mp4")
	if err := os.WriteFile(path, []byte("12"), 0o644); err != nil {
		t.Fatal(err)
	}
	span := endedAgo(time.Hour)
	age(t, path, time.Hour-time.Second)

	ensure(t, c, dir, span) // fetch fails
	srv.body.Store("12")
	ensure(t, c, dir, span) // retried, no better
	ensure(t, c, dir, span) // not checked again
	if got := srv.fetches.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}
}

func TestTemporaryClipIsNotCacheableByClients(t *testing.T) {
	c, _ := newClipServer(t, "12")
	for want, span := range map[string]ClipSpan{"no-store": endedAgo(0), "": endedAgo(time.Hour)} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/clip", nil)
		if err := c.ServeCachedClip(w, r, "evt", t.TempDir(), span); err != nil {
			t.Fatal(err)
		}
		if got := w.Header().Get("Cache-Control"); got != want {
			t.Fatalf("Cache-Control = %q, want %q", got, want)
		}
	}
}

func TestCacheClipWhenCompleteWaits(t *testing.T) {
	c, _ := newClipServer(t, "20")
	dir := t.TempDir()
	span := endedAgo(clipSettleDelay - 300*time.Millisecond)
	start := time.Now()
	if err := c.CacheClipWhenComplete("evt", dir, span); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 250*time.Millisecond {
		t.Fatal("did not wait for the footage to be saved")
	}
	if _, err := os.Stat(filepath.Join(dir, "evt.mp4")); err != nil {
		t.Fatalf("clip not kept: %v", err)
	}
}
