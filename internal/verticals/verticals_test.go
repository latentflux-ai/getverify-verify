package verticals

import "testing"

func TestActivationAndStatusIsolation(t *testing.T) {
	if !IsActiveVertical("roofing") || IsActiveVertical("medicare") || IsActiveVertical("unknown") {
		t.Fatal("activation must distinguish active, reserved and unknown IDs")
	}
	statuses := VerticalStatuses()
	if statuses["medicare"] != "reserved" {
		t.Fatal("reserved status missing")
	}
	statuses["roofing"] = "reserved"
	if !IsActiveVertical("roofing") {
		t.Fatal("caller mutated the generated registry")
	}
}
