-- When an event was first worth showing: Frigate had a snapshot or clip for it,
-- or the object had moved. NULL events are not pushed or listed.
--
-- Existing events were already pushed, so all are confirmed except finished,
-- unpinned ones that have no media and never moved.
ALTER TABLE events ADD COLUMN confirmed_at INTEGER;

UPDATE events SET confirmed_at = created_at
WHERE end_time IS NULL
   OR has_snapshot = 1
   OR has_clip = 1
   OR keep_clip = 1
   OR COALESCE(json_extract(raw_json, '$.after.position_changes'), 1) > 0;
