package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/tarazel/beacon-gateway/internal/apns"
	"github.com/tarazel/beacon-gateway/internal/config"
	"github.com/tarazel/beacon-gateway/internal/db"
	"github.com/tarazel/beacon-gateway/internal/events"
	"github.com/tarazel/beacon-gateway/internal/frigate"
)

// pushRecorder is a push transport that records the notifications it is given.
type pushRecorder struct{ sent []apns.Notification }

func (p *pushRecorder) Name() string { return "record" }
func (p *pushRecorder) BuildPayload(_ string, n apns.Notification) ([]byte, error) {
	p.sent = append(p.sent, n)
	return []byte(`{}`), nil
}
func (p *pushRecorder) Deliver(context.Context, string, string, []string, []byte) ([]apns.Result, error) {
	return nil, nil
}

// An event is pushed and listed once it has media or has moved, and only once.
func TestDispatcherPushesOnlyConfirmedEvents(t *testing.T) {
	type msg struct {
		phase    frigate.EventPhase
		moves    int
		snapshot bool
		clip     bool
	}
	still := msg{phase: frigate.PhaseNew}
	stillEnd := msg{phase: frigate.PhaseEnd}
	moved := msg{phase: frigate.PhaseUpdate, moves: 1, snapshot: true, clip: true}
	movedEnd := msg{phase: frigate.PhaseEnd, moves: 1, snapshot: true, clip: true}

	for _, tc := range []struct {
		name         string
		msgs         []msg
		wantPush     bool
		wantSnapshot bool
	}{
		{"never moves", []msg{still, {phase: frigate.PhaseUpdate}, stillEnd}, false, false},
		{"moving from the start", []msg{{phase: frigate.PhaseNew, moves: 1, snapshot: true, clip: true}, moved, movedEnd}, true, true},
		{"moves later", []msg{still, moved, movedEnd}, true, true},
		{"confirmed only at the end", []msg{still, movedEnd}, true, true},
		{"redelivered", []msg{moved, moved}, true, true},
		{"clip without snapshot", []msg{{phase: frigate.PhaseNew, clip: true}}, true, false},
		{"moved with media turned off", []msg{{phase: frigate.PhaseNew, moves: 1}}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			database, err := db.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if _, err := database.ExecContext(ctx, `INSERT INTO users (id, apple_sub, role, created_at) VALUES ('u', 'sub', 'admin', 0)`); err != nil {
				t.Fatal(err)
			}
			if _, err := database.ExecContext(ctx, `INSERT INTO devices (id, user_id, apns_token, last_seen_at, created_at) VALUES ('d', 'u', 'tok', 0, 0)`); err != nil {
				t.Fatal(err)
			}
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			rec := &pushRecorder{}
			store := events.NewStore(database)
			// No Frigate client: clip pre-warming is not under test.
			handle := eventDispatcher(log, store, apns.NewSender(rec, database, nil, false, log), nil, &config.Config{PublicBaseURL: "https://gw.example"})

			for _, m := range tc.msgs {
				payload, err := json.Marshal(frigate.MQTTEvent{Type: m.phase, After: frigate.EventState{
					ID: "e1", Camera: "cam", Label: "car", StartTime: 1000,
					PositionChanges: m.moves, HasSnapshot: m.snapshot, HasClip: m.clip,
				}})
				if err != nil {
					t.Fatal(err)
				}
				handle(ctx, "frigate/events", payload)
			}

			want := 0
			if tc.wantPush {
				want = 1
			}
			if len(rec.sent) != want {
				t.Fatalf("pushes = %d, want %d", len(rec.sent), want)
			}
			if tc.wantPush && (rec.sent[0].SnapshotURL != "") != tc.wantSnapshot {
				t.Errorf("snapshot url = %q, want one: %v", rec.sent[0].SnapshotURL, tc.wantSnapshot)
			}
			list, err := store.List(ctx, events.ListFilter{})
			if err != nil {
				t.Fatal(err)
			}
			if len(list) != want {
				t.Errorf("listed = %d, want %d", len(list), want)
			}
			// Deep links to an event still resolve, listed or not.
			if ev, err := store.Get(ctx, "e1"); err != nil || ev == nil {
				t.Errorf("get: %v, %v", ev, err)
			}
		})
	}
}
