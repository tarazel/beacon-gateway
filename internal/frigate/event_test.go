package frigate

import "testing"

func TestParseEventRejectsUnsafeIDs(t *testing.T) {
	for id, ok := range map[string]bool{
		"1732730000.123456-ab12cd": true,
		"evt_1":                    true,
		"":                         false,
		"..":                       false,
		".hidden":                  false,
		"../../etc/x":              false,
		"a/b":                      false,
		`a\\b`:                     false,
		"a?b":                      false,
	} {
		_, err := ParseEvent([]byte(`{"type":"new","after":{"id":"` + id + `"}}`))
		if (err == nil) != ok {
			t.Errorf("id %q: err=%v, want ok=%v", id, err, ok)
		}
	}
}

// A frigate/events message in the shape Frigate's MQTT docs give, after face
// recognition has named the person.
const recognizedPersonEvent = `{
  "type": "update",
  "before": {
    "id": "1732730000.123456-ab12cd", "camera": "doorbell", "frame_time": 1732730002.1,
    "label": "person", "sub_label": null, "top_score": 0.84, "score": 0.81,
    "false_positive": false, "start_time": 1732730000.12, "end_time": null,
    "current_zones": [], "entered_zones": [], "has_clip": true, "has_snapshot": true,
    "position_changes": 1, "attributes": {}, "current_attributes": []
  },
  "after": {
    "id": "1732730000.123456-ab12cd", "camera": "doorbell", "frame_time": 1732730004.3,
    "label": "person", "sub_label": ["Emma", 0.79], "top_score": 0.86, "score": 0.83,
    "false_positive": false, "start_time": 1732730000.12, "end_time": null,
    "current_zones": ["porch"], "entered_zones": ["porch"], "has_clip": true,
    "has_snapshot": true, "position_changes": 2,
    "attributes": {"face": 0.86}, "current_attributes": [
      {"label": "face", "score": 0.86, "box": [100, 40, 160, 110]}
    ]
  }
}`

func TestParseEventKeepsRecognizedName(t *testing.T) {
	ev, err := ParseEvent([]byte(recognizedPersonEvent))
	if err != nil {
		t.Fatalf("ParseEvent: %v", err)
	}
	if ev.After.SubLabel == nil || *ev.After.SubLabel != "Emma" {
		t.Fatalf("after.sub_label = %v, want Emma", ev.After.SubLabel)
	}
	if ev.Before == nil || ev.Before.SubLabel != nil {
		t.Fatalf("before.sub_label = %v, want nil", ev.Before)
	}
	// The rest of the event still decodes around the custom field.
	a := ev.After
	if a.Camera != "doorbell" || a.Label != "person" || !a.HasSnapshot || !a.HasClip ||
		a.PositionChanges != 2 || a.TopScore != 0.86 || len(a.Zones) != 1 || a.Zones[0] != "porch" {
		t.Fatalf("after decoded wrong: %+v", a)
	}
}

func TestParseEventSubLabelShapes(t *testing.T) {
	for raw, want := range map[string]string{
		`["Emma", 0.79]`:   "Emma",
		`["Emma"]`:         "Emma",
		`"Emma"`:           "Emma",
		`null`:             "",
		`""`:               "",
		`[]`:               "",
		`["", 0.5]`:        "",
		`[0.79, "Emma"]`:   "",
		`{"name": "Emma"}`: "",
		`42`:               "",
		`omit`:             "",
	} {
		field := `,"sub_label":` + raw
		if raw == "omit" {
			field = ""
		}
		ev, err := ParseEvent([]byte(`{"type":"new","after":{"id":"evt_1","label":"person"` + field + `}}`))
		if err != nil {
			t.Errorf("sub_label %s: event dropped: %v", raw, err)
			continue
		}
		got := ""
		if ev.After.SubLabel != nil {
			got = *ev.After.SubLabel
		}
		if got != want {
			t.Errorf("sub_label %s: got %q, want %q", raw, got, want)
		}
		if ev.After.Label != "person" {
			t.Errorf("sub_label %s: label = %q, want person", raw, ev.After.Label)
		}
	}
}
