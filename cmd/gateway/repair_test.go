package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tarazel/beacon-gateway/internal/config"
	"github.com/tarazel/beacon-gateway/internal/db"
	"github.com/tarazel/beacon-gateway/internal/events"
	"github.com/tarazel/beacon-gateway/internal/frigate"
)

// Only clips saved before their event's footage was complete are fetched again.
func TestRepairClipsFetchesOnlyEarlyCopies(t *testing.T) {
	ctx := context.Background()
	database, err := db.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	store := events.NewStore(database)

	var fetched []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched = append(fetched, r.URL.Path)
		http.Error(w, "expired", http.StatusBadRequest)
	}))
	defer srv.Close()

	dir := t.TempDir()
	end := float64(time.Now().Add(-time.Hour).Unix())
	for id, savedAfterEnd := range map[string]time.Duration{"early": time.Second, "late": 10 * time.Minute} {
		ev := &frigate.MQTTEvent{Type: frigate.PhaseEnd, After: frigate.EventState{ID: id, Camera: "cam", Label: "person", StartTime: end - 20, EndTime: &end, HasClip: true}}
		if _, err := store.Upsert(ctx, ev, []byte("{}")); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, id+".mp4")
		if err := os.WriteFile(path, []byte("clip"), 0o644); err != nil {
			t.Fatal(err)
		}
		saved := time.Unix(int64(end), 0).Add(savedAfterEnd)
		if err := os.Chtimes(path, saved, saved); err != nil {
			t.Fatal(err)
		}
	}

	repairClips(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), store, frigate.NewClient(config.Frigate{BaseURL: srv.URL}), dir)

	if len(fetched) != 1 || fetched[0] != "/api/events/early/clip.mp4" {
		t.Fatalf("fetched %v, want only the early copy", fetched)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "early.mp4")); err != nil || string(b) != "clip" {
		t.Fatalf("old copy not kept: %q, %v", b, err)
	}
}
