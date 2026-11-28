-- Multi-use invite codes. Until now every invite was strictly single-use, which
-- is right for onboarding one family member but wrong for a code that has to be
-- handed to a group: App Review (a reviewer may sign in more than once, and a
-- resubmission gets a different reviewer), or a public "try the demo" code.
--
-- max_uses = 1 preserves the original single-use behaviour and stays the default.
-- max_uses = 0 means unlimited. An invite is redeemable while
--   (max_uses = 0 OR uses < max_uses) AND (expires_at IS NULL OR expires_at > now).
--
-- consumed_by/consumed_at keep their meaning for single-use invites and record
-- the *most recent* redemption for multi-use ones.
ALTER TABLE invites ADD COLUMN max_uses INTEGER NOT NULL DEFAULT 1;
ALTER TABLE invites ADD COLUMN uses     INTEGER NOT NULL DEFAULT 0;

-- Existing consumed invites have already been used exactly once.
UPDATE invites SET uses = 1 WHERE consumed_at IS NOT NULL;
