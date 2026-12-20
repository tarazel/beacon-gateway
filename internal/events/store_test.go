package events_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/tarazel/beacon-gateway/internal/db"
	"github.com/tarazel/beacon-gateway/internal/events"
	"github.com/tarazel/beacon-gateway/internal/frigate"
)

// newStoreWith returns a store holding n confirmed events, one a second,
// newest last: event i starts at 1000+i.
func newStoreWith(t *testing.T, n int) *events.Store {
	t.Helper()
	ctx := context.Background()
	database, err := db.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	store := events.NewStore(database)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("e%d", i)
		ev := &frigate.MQTTEvent{Type: frigate.PhaseNew, After: frigate.EventState{
			ID: id, Camera: "cam", Label: "car", StartTime: float64(1000 + i),
		}}
		if err := store.Upsert(ctx, ev, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Confirm(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func TestListLimit(t *testing.T) {
	store := newStoreWith(t, 600)
	for _, tc := range []struct{ ask, want int }{
		{0, events.DefaultListLimit},
		{-1, events.DefaultListLimit},
		{50, 50},
		{500, 500},
		// Asking for more than the cap gets the cap, not the smaller default.
		{1000, events.MaxListLimit},
	} {
		list, err := store.List(context.Background(), events.ListFilter{Limit: tc.ask})
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != tc.want {
			t.Errorf("limit %d: got %d events, want %d", tc.ask, len(list), tc.want)
		}
	}
}

func TestListUntilPagesBack(t *testing.T) {
	store := newStoreWith(t, 10)
	ctx := context.Background()
	first, err := store.List(ctx, events.ListFilter{Limit: 4})
	if err != nil {
		t.Fatal(err)
	}
	if first[0].ID != "e9" || first[3].ID != "e6" {
		t.Fatalf("first page = %s..%s, want e9..e6", first[0].ID, first[3].ID)
	}
	// The next page starts at the oldest start time already held, inclusive.
	until := first[len(first)-1].StartTime
	next, err := store.List(ctx, events.ListFilter{Limit: 4, Until: &until})
	if err != nil {
		t.Fatal(err)
	}
	if next[0].ID != "e6" || next[3].ID != "e3" {
		t.Fatalf("next page = %s..%s, want e6..e3", next[0].ID, next[3].ID)
	}
}
