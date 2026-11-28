package frigate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tarazel/beacon-gateway/internal/config"
	"golang.org/x/sync/singleflight"
)

// ErrSearchNotEnabled is returned by SearchEvents when Frigate reports that
// semantic search is disabled (config semantic_search.enabled=false). Handlers
// map it to a 501 so the client can show a "not enabled" state rather than a
// generic error — most self-hosters won't have the feature turned on.
var ErrSearchNotEnabled = errors.New("semantic search not enabled")

var forwardedRequestHeaders = []string{
	"Range",
	"If-None-Match",
	"If-Modified-Since",
}

var forwardedResponseHeaders = []string{
	"Content-Type",
	"Content-Length",
	"Content-Range",
	"Accept-Ranges",
	"ETag",
	"Last-Modified",
	"Cache-Control",
}

type Client struct {
	cfg       config.Frigate
	streaming *http.Client

	// clipGroup dedupes concurrent clip caching for the same id (e.g. a background
	// pre-warm racing a user tapping the push), so ffmpeg never runs twice against
	// the same temp files. Different ids still cache concurrently. The fetch itself
	// runs on a detached context (see EnsureCachedClip) so a caller dropping out
	// doesn't abort the fill for everyone else waiting on it.
	clipGroup singleflight.Group
}

func NewClient(cfg config.Frigate) *Client {
	return &Client{
		cfg: cfg,
		streaming: &http.Client{
			Transport: &http.Transport{
				ResponseHeaderTimeout: 30 * time.Second,
				IdleConnTimeout:       90 * time.Second,
			},
		},
	}
}

// Proxy forwards a GET to Frigate, including Range and conditional headers,
// and streams the response (including 206 Partial Content) back to the client.
// Uses no client-side timeout for the body so large clips can stream; the
// caller's request context governs cancellation.
func (c *Client) Proxy(path string, w http.ResponseWriter, r *http.Request) error {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	method := r.Method
	if method != http.MethodGet && method != http.MethodHead {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+path, nil)
	if err != nil {
		return err
	}
	for _, h := range forwardedRequestHeaders {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	c.applyAuth(req)

	resp, err := c.streaming.Do(req)
	if err != nil {
		return fmt.Errorf("frigate request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 {
		return fmt.Errorf("frigate returned %d", resp.StatusCode)
	}

	for _, h := range forwardedResponseHeaders {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return nil
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

func (c *Client) applyAuth(req *http.Request) {
	if c.cfg.CFAccessClientID != "" && c.cfg.CFAccessClientSecret != "" {
		req.Header.Set("CF-Access-Client-Id", c.cfg.CFAccessClientID)
		req.Header.Set("CF-Access-Client-Secret", c.cfg.CFAccessClientSecret)
	}
}

// CameraFPS fetches Frigate's /api/stats and returns each camera's current
// source frame rate (camera_fps), keyed by Frigate camera id. A camera reporting
// 0 has no live frames — ffmpeg has crashed, the RTSP stream is unreachable, or
// the camera is down. The camera-health monitor polls this to flag offline
// cameras. Uses the caller's context for cancellation/timeout.
func (c *Client) CameraFPS(ctx context.Context) (map[string]float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+"/api/stats", nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)

	resp, err := c.streaming.Do(req)
	if err != nil {
		return nil, fmt.Errorf("frigate stats: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("frigate stats status %d", resp.StatusCode)
	}

	var stats struct {
		Cameras map[string]struct {
			CameraFPS float64 `json:"camera_fps"`
		} `json:"cameras"`
	}
	// Cap the read: /api/stats is a few KB, and this runs on a timer.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&stats); err != nil {
		return nil, fmt.Errorf("frigate stats decode: %w", err)
	}
	out := make(map[string]float64, len(stats.Cameras))
	for name, s := range stats.Cameras {
		out[name] = s.CameraFPS
	}
	return out, nil
}

// Stats is the subset of Frigate's /api/stats surfaced by the system-health
// endpoint: per-camera frame rates, detector inference speed, storage usage,
// plus Frigate's version and uptime. Storage figures are in MB (Frigate's unit).
type Stats struct {
	Cameras      map[string]CameraStat   `json:"cameras"`
	Detectors    map[string]DetectorStat `json:"detectors"`
	DetectionFPS float64                 `json:"detection_fps"`
	Service      ServiceStat             `json:"service"`
}

type CameraStat struct {
	CameraFPS    float64 `json:"camera_fps"`
	DetectionFPS float64 `json:"detection_fps"`
	ProcessFPS   float64 `json:"process_fps"`
	SkippedFPS   float64 `json:"skipped_fps"`
}

type DetectorStat struct {
	InferenceSpeed float64 `json:"inference_speed"` // milliseconds
}

type ServiceStat struct {
	Version string                 `json:"version"`
	Uptime  float64                `json:"uptime"` // seconds
	Storage map[string]StorageStat `json:"storage"`
}

type StorageStat struct {
	Free      float64 `json:"free"`  // MB
	Total     float64 `json:"total"` // MB
	Used      float64 `json:"used"`  // MB
	MountType string  `json:"mount_type"`
}

// Stats fetches and parses Frigate's /api/stats for the health endpoint. Unlike
// CameraFPS (called on a timer, so kept minimal), this is on-demand and returns
// the richer payload. Uses the caller's context for cancellation/timeout.
func (c *Client) Stats(ctx context.Context) (*Stats, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+"/api/stats", nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)

	resp, err := c.streaming.Do(req)
	if err != nil {
		return nil, fmt.Errorf("frigate stats: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("frigate stats status %d", resp.StatusCode)
	}

	var stats Stats
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&stats); err != nil {
		return nil, fmt.Errorf("frigate stats decode: %w", err)
	}
	return &stats, nil
}

// SearchResult is the subset of a Frigate semantic-search hit the gateway needs:
// the event id (to hydrate the full event from the local store) and its camera
// (to enforce the caller's per-camera scope). Frigate returns hits in relevance
// order; the gateway preserves that order.
type SearchResult struct {
	ID     string `json:"id"`
	Camera string `json:"camera"`
}

// SearchEvents runs a natural-language semantic search against Frigate's
// /api/events/search (CLIP embeddings) and returns matching event ids in
// relevance order. cams, when non-empty, scopes the search to those camera ids
// (Frigate's `cameras` filter) so a scoped member never even embeds against
// cameras they can't see. Returns ErrSearchNotEnabled when the Frigate instance
// has semantic search disabled. Uses the caller's context for cancellation.
func (c *Client) SearchEvents(ctx context.Context, query string, limit int, cams []string) ([]SearchResult, error) {
	q := url.Values{}
	q.Set("query", query)
	q.Set("limit", strconv.Itoa(limit))
	if len(cams) > 0 {
		q.Set("cameras", strings.Join(cams, ","))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+"/api/events/search?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)

	resp, err := c.streaming.Do(req)
	if err != nil {
		return nil, fmt.Errorf("frigate search: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("frigate search read: %w", err)
	}
	// Frigate answers a disabled-feature request with 400 + a "not enabled"
	// message; surface that as a typed error so the handler can 501 instead of 502.
	if resp.StatusCode == http.StatusBadRequest && bytes.Contains(bytes.ToLower(body), []byte("not enabled")) {
		return nil, ErrSearchNotEnabled
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("frigate search status %d", resp.StatusCode)
	}
	var results []SearchResult
	if err := json.Unmarshal(body, &results); err != nil {
		return nil, fmt.Errorf("frigate search decode: %w", err)
	}
	return results, nil
}

// ServeCachedClip serves event clip <id> with full HTTP Range support.
// Frigate generates clips on-demand as a streamed ffmpeg remux with no
// Content-Length and no Range support, which AVPlayer cannot play. So on the
// first request we download the whole clip into cacheDir, then serve it with
// http.ServeFile (which provides Range / 206 / Content-Length). Subsequent
// range requests during playback are served straight from disk.
func (c *Client) ServeCachedClip(w http.ResponseWriter, r *http.Request, id, cacheDir string, span ClipSpan) error {
	path, err := c.EnsureCachedClip(r.Context(), id, cacheDir, span)
	if err != nil {
		return err
	}
	if strings.HasSuffix(path, ProvisionalClipSuffix) {
		w.Header().Set("Cache-Control", "no-store")
	}
	http.ServeFile(w, r, path)
	return nil
}

// CacheClipWhenComplete waits until all of an ended event's footage is saved,
// then caches its clip. Used to cache clips ahead of any request and to preserve
// pinned ones.
func (c *Client) CacheClipWhenComplete(id, cacheDir string, span ClipSpan) error {
	if at, ok := span.settlesAt(); ok {
		time.Sleep(time.Until(at))
	}
	ctx, cancel := context.WithTimeout(context.Background(), ClipCacheTimeout)
	defer cancel()
	_, err := c.EnsureCachedClip(ctx, id, cacheDir, span)
	return err
}

// EnsureCachedClip returns the path of a cached clip for event <id>, downloading
// and remuxing it if needed.
//
// Once the event's footage is complete the clip is kept as <cacheDir>/<id>.mp4,
// and a copy saved before then is fetched again. Until then the caller gets a
// temporary <id>.partial.mp4 holding what Frigate has so far, rebuilt after
// provisionalClipTTL.
//
// The download+remux runs on a context detached from the caller's ctx (see
// ClipCacheTimeout), not the caller's own. A caller whose ctx is cancelled first
// (e.g. their HTTP client disconnected — routine on cellular: tower handoffs,
// brief signal loss, backgrounding) just stops waiting; the fill keeps running in
// the background so it, or any concurrent/retrying caller for the same id already
// joined via clipGroup, can still finish it rather than restarting the expensive
// download+ffmpeg remux from zero on every interrupted attempt.
func (c *Client) EnsureCachedClip(ctx context.Context, id, cacheDir string, span ClipSpan) (string, error) {
	final := filepath.Join(cacheDir, id+".mp4")
	provisional := filepath.Join(cacheDir, id+ProvisionalClipSuffix)
	complete := span.complete(time.Now())

	// Fast path: a kept copy that can't be improved on yet, or at all.
	if info, ok := statClip(final); ok && (!complete || !span.Stale(info.ModTime())) {
		return final, nil
	}
	dest := final
	if !complete {
		dest = provisional
	}
	current := func() bool {
		info, ok := statClip(dest)
		if !ok {
			return false
		}
		if dest == final {
			return !span.Stale(info.ModTime())
		}
		return time.Since(info.ModTime()) < provisionalClipTTL
	}
	if current() {
		return dest, nil
	}

	resultCh := c.clipGroup.DoChan(dest, func() (any, error) {
		// Re-check: another caller may have finished the remux while we were
		// dispatched but before we acquired dedup (or while a prior singleflight
		// call for this file was still settling).
		if current() {
			return dest, nil
		}
		jobCtx, cancel := context.WithTimeout(context.Background(), ClipCacheTimeout)
		defer cancel()
		if _, ok := statClip(final); ok && dest == final {
			c.refreshClip(jobCtx, id, cacheDir, final, span)
			return final, nil
		}
		if err := c.cacheClip(jobCtx, id, cacheDir, dest); err != nil {
			return "", err
		}
		if dest == final {
			os.Remove(provisional)
		}
		return dest, nil
	})

	select {
	case res := <-resultCh:
		if res.Err != nil {
			return "", res.Err
		}
		return res.Val.(string), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// refreshClip re-fetches a clip that was saved too early. The old copy stays
// unless the new one is better; if the fetch fails it is retried on a later call.
func (c *Client) refreshClip(ctx context.Context, id, cacheDir, path string, span ClipSpan) {
	candidate := path + ".new"
	if err := c.cacheClip(ctx, id, cacheDir, candidate); err != nil {
		return
	}
	defer os.Remove(candidate)
	if span.better(clipDurationSeconds(ctx, candidate), clipDurationSeconds(ctx, path)) {
		os.Rename(candidate, path)
		return
	}
	// Keep the old copy and mark it checked.
	now := time.Now()
	os.Chtimes(path, now, now)
}

// statClip returns the file info of a non-empty cached clip.
func statClip(path string) (os.FileInfo, bool) {
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 {
		return nil, false
	}
	return info, true
}

func (c *Client) cacheClip(ctx context.Context, id, cacheDir, cachePath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+"/api/events/"+id+"/clip.mp4", nil)
	if err != nil {
		return err
	}
	c.applyAuth(req)
	resp, err := c.streaming.Do(req)
	if err != nil {
		return fmt.Errorf("frigate clip request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("frigate clip status %d", resp.StatusCode)
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}

	// Download the raw clip first. Frigate serves a fragmented MP4 whose moov
	// declares a zero duration, which AVPlayer cannot play.
	raw := cachePath + ".raw"
	f, err := os.Create(raw)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		os.Remove(raw)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(raw)
		return err
	}
	defer os.Remove(raw)

	// Remux into a non-fragmented, faststart MP4 with a real duration; retag
	// hev1 -> hvc1 for AVPlayer. ServeFile then plays it with Range support.
	//
	// Frigate builds the clip by concatenating recording *segments*, which
	// leaves timestamp discontinuities. Plain `-c copy` carried those straight
	// through, so the audio stuttered at every seam and AVPlayer could stop
	// short. The fix, validated against real deimos clips (4608x1728 HEVC,
	// ~19.5fps, no B-frames):
	//   - video: copied (HEVC stays HEVC, lossless). A full re-encode is the
	//     only thing that could drop the duplicate frames at the segment seams,
	//     but re-encoding 4608x1728 HEVC on the CPU per clip is far too slow, so
	//     we don't. Those seams remain as imperceptible micro-hitches; they
	//     don't truncate or corrupt (decode is clean).
	//   - audio: re-encoded to AAC through aresample async=1, which stretches/
	//     pads across the seams to keep it continuous. Copy can't fix this — the
	//     gaps are baked into the packet timestamps. 0:a:0? maps audio only if
	//     present, so a silent clip still remuxes fine.
	//   - timestamps: -fflags +genpts regenerates PTS so the recomputed moov
	//     duration spans the whole clip. (Do NOT add -avoid_negative_ts
	//     make_zero — empirically it shifted the video start ~64ms ahead of the
	//     audio; plain genpts keeps both anchored at 0.)
	//   - codec tag: only HEVC needs the hev1 -> hvc1 retag for AVPlayer. Tagging
	//     an H.264 stream "hvc1" makes players read it as HEVC and fail, so the tag
	//     is applied ONLY when the source is HEVC (see probeVideoCodec). This keeps
	//     the remux correct whether the camera records H.265 or H.264.
	//
	// Corrupt-source path (TRACK.md EXT-1): Frigate's HEVC clip export sometimes
	// emits frames smeared across hundreds of hours (non-monotonic DTS), which the
	// async resampler above turns into a multi-hour clip — and actually HANGS
	// ffmpeg (it tries to pad the giant gaps with silence). When the source
	// duration is absurd we can't trust its timestamps at all, so we REBUILD them
	// from frame/sample order instead: video re-timestamped at the camera's fps via
	// the `setts` bitstream filter (still `-c copy`, no re-encode), audio via
	// `asetpts` on consumed samples. Validated on-device against a 41h clip → ~56s.
	codec := probeVideoCodec(ctx, raw)
	corrupt := clipDurationSeconds(ctx, raw) > corruptClipDurationThreshold.Seconds()

	tmp := cachePath + ".tmp"
	args := []string{"-nostdin", "-y"}
	if !corrupt {
		args = append(args, "-fflags", "+genpts")
	}
	args = append(args, mp4Input...)
	args = append(args, "-i", raw, "-map", "0:v:0", "-map", "0:a:0?", "-c:v", "copy")
	if corrupt {
		args = append(args,
			"-bsf:v", fmt.Sprintf("setts=pts=N/(%d*TB):dts=N/(%d*TB)", clipRebuildFPS, clipRebuildFPS),
			"-c:a", "aac", "-b:a", "128k", "-af", "asetpts=NB_CONSUMED_SAMPLES/SR/TB")
	} else {
		args = append(args, "-c:a", "aac", "-b:a", "128k", "-af", "aresample=async=1:first_pts=0")
	}
	args = append(args, "-movflags", "+faststart")
	if codec == "hevc" {
		args = append(args, "-tag:v", "hvc1")
	}
	args = append(args, "-f", "mp4", tmp) // temp file ends in .tmp, so force the muxer

	cmd := exec.CommandContext(ctx, "ffmpeg", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("ffmpeg remux clip: %w (%s)", err, lastLine(out))
	}
	return os.Rename(tmp, cachePath)
}

const (
	// ClipCacheTimeout bounds the detached download+remux job started by
	// EnsureCachedClip, independent of any one caller's own request lifetime.
	ClipCacheTimeout = 5 * time.Minute
	// corruptClipDurationThreshold: a real Frigate event clip is at most minutes;
	// anything past this is the EXT-1 timestamp corruption (frames smeared across
	// hundreds of hours), which triggers the rebuild-timestamps remux path. Set
	// generously so it can never false-positive on a legitimate event clip.
	corruptClipDurationThreshold = 2 * time.Hour
	// clipRebuildFPS is the frame rate used to rebuild timestamps for a corrupt
	// clip (the deimos main stream runs at 20fps). The corrupt source's own frame
	// rate is unreadable, so we assume the camera's configured rate.
	clipRebuildFPS = 20
)

// mp4Input pins ffmpeg and ffprobe to reading a local MP4. Without it they guess
// the format from the content, which would expose every demuxer and protocol in
// the build to whatever was downloaded.
var mp4Input = []string{"-protocol_whitelist", "file", "-f", "mov"}

// probe runs ffprobe over a downloaded clip.
func probe(ctx context.Context, path string, args ...string) ([]byte, error) {
	full := append([]string{"-v", "error"}, mp4Input...)
	full = append(full, args...)
	full = append(full, "-of", "default=nw=1:nk=1", path)
	return exec.CommandContext(ctx, "ffprobe", full...).Output()
}

// probeVideoCodec returns the first video stream's codec name (e.g. "hevc",
// "h264") via ffprobe, or "" if it can't be determined. Used to decide the
// output codec tag in the remux.
func probeVideoCodec(ctx context.Context, path string) string {
	out, err := probe(ctx, path, "-select_streams", "v:0", "-show_entries", "stream=codec_name")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// clipDurationSeconds returns the container duration in seconds via ffprobe, or 0
// if it can't be determined. Used to detect the EXT-1 corruption (absurd duration).
func clipDurationSeconds(ctx context.Context, path string) float64 {
	out, err := probe(ctx, path, "-show_entries", "format=duration")
	if err != nil {
		return 0
	}
	d, err := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
	if err != nil {
		return 0
	}
	return d
}

func lastLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 200 {
		s = s[len(s)-200:]
	}
	return s
}
