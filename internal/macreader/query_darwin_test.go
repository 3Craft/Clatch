package macreader

import "testing"

func TestRejectsChangesAndArguments(t *testing.T) {
	for _, verb := range []string{"pause", "resume", "add", "remove", "reload", "watch", "show --apply", "status --config /tmp/override"} {
		if data, err := Read(t.Context(), verb); err == nil || len(data) != 0 {
			t.Fatalf("accepted %q", verb)
		}
	}
}
