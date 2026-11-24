package hello

import "testing"

func TestMessage(t *testing.T) {
	if got := Message(); got != "probe control plane" {
		t.Fatalf("Message() = %q, want %q", got, "probe control plane")
	}
}
