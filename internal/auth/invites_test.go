package auth

import (
	"testing"
	"time"
)

func TestInviteLifecycle(t *testing.T) {
	s, ctx := newTestStore(t)

	code, err := NewInviteCode()
	if err != nil {
		t.Fatalf("gen code: %v", err)
	}
	inv, err := s.CreateInvite(ctx, code, RoleMember, []string{"front_door"}, "brother", "", nil, 1)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !inv.Pending() {
		t.Fatalf("fresh invite should be pending")
	}

	got, err := s.GetInvite(ctx, code)
	if err != nil || got == nil {
		t.Fatalf("get: got=%v err=%v", got, err)
	}
	if got.Role != RoleMember || len(got.Cameras) != 1 || got.Cameras[0] != "front_door" || got.Note != "brother" {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}

	// Single-use: first consume succeeds, second fails.
	user, _ := s.FindOrCreateUser(ctx, "sub-invitee", "b@example.com", "Bro", RoleMember)
	if ok, err := s.ConsumeInvite(ctx, code, user.ID); err != nil || !ok {
		t.Fatalf("first consume should succeed: ok=%v err=%v", ok, err)
	}
	if ok, err := s.ConsumeInvite(ctx, code, user.ID); err != nil || ok {
		t.Fatalf("second consume should fail: ok=%v err=%v", ok, err)
	}
	got, _ = s.GetInvite(ctx, code)
	if got.Pending() || got.ConsumedAt == nil || got.ConsumedBy != user.ID {
		t.Fatalf("consumed invite state wrong: %+v", got)
	}
}

func TestInviteExpiry(t *testing.T) {
	s, ctx := newTestStore(t)

	past := time.Now().Add(-time.Minute)
	code, _ := NewInviteCode()
	if _, err := s.CreateInvite(ctx, code, RoleAdmin, nil, "", "", &past, 1); err != nil {
		t.Fatalf("create: %v", err)
	}
	got, _ := s.GetInvite(ctx, code)
	if got.Pending() {
		t.Fatalf("expired invite should not be pending")
	}
	if ok, _ := s.ConsumeInvite(ctx, code, "someone"); ok {
		t.Fatalf("expired invite should not be consumable")
	}

	// Unknown code -> nil, no error.
	if got, err := s.GetInvite(ctx, "NOPE-NOPE"); err != nil || got != nil {
		t.Fatalf("unknown invite: got=%v err=%v", got, err)
	}
}

// A capped multi-use invite (the App Review / demo-code case) admits exactly
// max_uses redemptions and no more.
func TestInviteMultiUseCap(t *testing.T) {
	s, ctx := newTestStore(t)

	code, _ := NewInviteCode()
	inv, err := s.CreateInvite(ctx, code, RoleMember, nil, "app review", "", nil, 3)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if inv.MaxUses != 3 || inv.Uses != 0 {
		t.Fatalf("fresh invite should be 0/3, got %d/%d", inv.Uses, inv.MaxUses)
	}

	reviewer, _ := s.FindOrCreateUser(ctx, "sub-reviewer", "r@example.com", "Reviewer", RoleMember)
	for i := 1; i <= 3; i++ {
		if ok, err := s.ConsumeInvite(ctx, code, reviewer.ID); err != nil || !ok {
			t.Fatalf("consume %d should succeed: ok=%v err=%v", i, ok, err)
		}
		got, _ := s.GetInvite(ctx, code)
		if got.Uses != i {
			t.Fatalf("after consume %d, uses = %d", i, got.Uses)
		}
		// Still redeemable until the cap is actually reached.
		if wantPending := i < 3; got.Pending() != wantPending {
			t.Fatalf("after consume %d: pending=%v want %v", i, got.Pending(), wantPending)
		}
	}
	if ok, err := s.ConsumeInvite(ctx, code, reviewer.ID); err != nil || ok {
		t.Fatalf("consume past the cap should fail: ok=%v err=%v", ok, err)
	}
	got, _ := s.GetInvite(ctx, code)
	if got.Uses != 3 {
		t.Fatalf("a rejected consume must not increment uses: %d", got.Uses)
	}
	if !got.Exhausted() || got.Expired() {
		t.Fatalf("want exhausted-but-not-expired, got %+v", got)
	}
}

// max_uses = 0 means unlimited — but expiry still applies, which is what keeps
// a public demo code from living forever.
func TestInviteUnlimited(t *testing.T) {
	s, ctx := newTestStore(t)

	code, _ := NewInviteCode()
	if _, err := s.CreateInvite(ctx, code, RoleMember, nil, "demo", "", nil, 0); err != nil {
		t.Fatalf("create: %v", err)
	}
	user, _ := s.FindOrCreateUser(ctx, "sub-demo", "d@example.com", "Demo", RoleMember)
	for i := 0; i < 25; i++ {
		if ok, err := s.ConsumeInvite(ctx, code, user.ID); err != nil || !ok {
			t.Fatalf("unlimited consume %d should succeed: ok=%v err=%v", i, ok, err)
		}
	}
	got, _ := s.GetInvite(ctx, code)
	if got.Exhausted() || !got.Pending() || got.Uses != 25 {
		t.Fatalf("unlimited invite should never exhaust: %+v", got)
	}

	expired, _ := NewInviteCode()
	past := time.Now().Add(-time.Minute)
	if _, err := s.CreateInvite(ctx, expired, RoleMember, nil, "demo", "", &past, 0); err != nil {
		t.Fatalf("create expired: %v", err)
	}
	if ok, _ := s.ConsumeInvite(ctx, expired, user.ID); ok {
		t.Fatalf("expiry must still bound an unlimited invite")
	}
}

func TestInviteCodeFormat(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		c, err := NewInviteCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(c) != 9 || c[4] != '-' { // XXXX-XXXX
			t.Fatalf("unexpected code format: %q", c)
		}
		if seen[c] {
			t.Fatalf("duplicate code generated: %q", c)
		}
		seen[c] = true
	}
}
