package protocol

import (
	"reflect"
	"testing"
)

func TestValidateActionName(t *testing.T) {
	valid := []string{
		"cert.deploy",
		"cert.challenge.mount",
		"cert.challenge.cleanup",
		"cert.rollback",
		"nginx.reload",
		"sys.mode",
		"sys.self_update",
		"custom-mod.sub_action",
	}
	for _, a := range valid {
		if err := ValidateActionName(a); err != nil {
			t.Fatalf("expected %q to be valid, got %v", a, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"cert",
		"nginx",
		"cert.*",
		"*.deploy",
		"*",
		"Cert.deploy",
		"cert..deploy",
		".cert.deploy",
		"cert.deploy.",
		"cert/deploy",
	}
	for _, a := range invalid {
		if err := ValidateActionName(a); err == nil {
			t.Fatalf("expected %q to be invalid", a)
		}
	}
}

func TestNormalizeEnabledActions(t *testing.T) {
	got, err := NormalizeEnabledActions([]string{" cert.deploy ", "sys.mode", "nginx.reload", "cert.deploy", "sys.upgrade"})
	if err != nil {
		t.Fatalf("NormalizeEnabledActions failed: %v", err)
	}
	want := []string{"cert.deploy", "nginx.reload"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	empty, err := NormalizeEnabledActions(nil)
	if err != nil {
		t.Fatalf("NormalizeEnabledActions(nil) failed: %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}

	if _, err := NormalizeEnabledActions([]string{"cert"}); err == nil {
		t.Fatal("expected bare module name to be rejected")
	}
	if _, err := NormalizeEnabledActions([]string{"cert.*"}); err == nil {
		t.Fatal("expected wildcard action to be rejected")
	}
}

func TestActionHelpers(t *testing.T) {
	if !IsSysAction("sys.mode") || !IsSysAction(" sys.upgrade ") || IsSysAction("cert.deploy") {
		t.Fatal("unexpected IsSysAction result")
	}
	actions := []string{"cert.deploy", "nginx.reload"}
	if !HasAction(actions, "cert.deploy") || HasAction(actions, "cert.rollback") {
		t.Fatal("unexpected HasAction result")
	}
	if !HasActionPrefix(actions, "cert.") || HasActionPrefix(actions, "docker.") {
		t.Fatal("unexpected HasActionPrefix result")
	}
}
