package frigate

import "time"

const (
	// clipSettleDelay is how long after an event ends Frigate may still be saving
	// the footage. It writes recordings in segments of about ten seconds and saves
	// each only once complete, so a clip requested sooner is cut short.
	clipSettleDelay = 30 * time.Second
	// provisionalClipTTL is how long a temporary clip of an unfinished event is
	// reused, so the several range requests of one playback see the same file.
	provisionalClipTTL = 30 * time.Second
	// missedEndAfter is the age at which an event with no recorded end is treated
	// as over: its end message was missed.
	missedEndAfter = 24 * time.Hour
	// clipSlack is how much longer than its event a clip can plausibly be.
	clipSlack = time.Minute
)

// ProvisionalClipSuffix names temporary clips in the cache directory.
const ProvisionalClipSuffix = ".partial.mp4"

// ClipSpan is when an event happened. A nil End means it is still in progress.
type ClipSpan struct {
	Start time.Time
	End   *time.Time
}

// settlesAt returns when all of the event's footage is saved. It reports false
// while the event has no end.
func (s ClipSpan) settlesAt() (time.Time, bool) {
	if s.End == nil {
		return time.Time{}, false
	}
	return s.End.Add(clipSettleDelay), true
}

// complete reports whether a clip fetched now can be kept permanently.
func (s ClipSpan) complete(now time.Time) bool {
	if at, ok := s.settlesAt(); ok {
		return !now.Before(at)
	}
	return !s.Start.IsZero() && now.Sub(s.Start) > missedEndAfter
}

// Stale reports whether a clip saved at savedAt may be missing the end of the
// event.
func (s ClipSpan) Stale(savedAt time.Time) bool {
	at, ok := s.settlesAt()
	return ok && savedAt.Before(at)
}

// better reports whether a re-fetched clip should replace a stale one, given both
// durations in seconds. A longer clip is not enough: Frigate may since have
// expired footage, and damaged recordings produce absurdly long clips.
func (s ClipSpan) better(fresh, old float64) bool {
	limit := (s.End.Sub(s.Start) + clipSlack).Seconds()
	plausible := func(d float64) bool { return d > 0 && d <= limit }
	return plausible(fresh) && (fresh > old+1 || !plausible(old))
}
