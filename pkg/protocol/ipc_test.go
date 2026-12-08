package protocol

import (
	"strings"
	"testing"
)

func TestValidateTaskID(t *testing.T) {
	valid := []string{
		"task-0123456789abcdef01234567",
		"task-1",
		"A_b-9",
		strings.Repeat("a", 128),
	}
	for _, id := range valid {
		if err := ValidateTaskID(id); err != nil {
			t.Fatalf("expected valid task_id %q to pass, got %v", id, err)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"../evil",
		"a/b",
		`a\b`,
		"task.1",
		"task 1",
		"task\x001",
		strings.Repeat("a", 129),
	}
	for _, id := range invalid {
		if err := ValidateTaskID(id); err == nil {
			t.Fatalf("expected invalid task_id %q to be rejected", id)
		}
	}
}
