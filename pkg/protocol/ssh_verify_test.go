package protocol

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifySSHSigWithRealSSHKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "release_ed25519")
	gen := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-f", keyPath, "-C", "ops@romdal")
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen keygen failed: %v\n%s", err, string(out))
	}

	pubBytes, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatalf("read pubkey: %v", err)
	}

	msgPath := filepath.Join(tmpDir, "manifest.json")
	msg := []byte(`{"version":"0.2.0","bundle_sha256":"deadbeef"}` + "\n")
	if err := os.WriteFile(msgPath, msg, 0600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	sign := exec.Command("ssh-keygen", "-Y", "sign", "-f", keyPath, "-n", "romdal-release", msgPath)
	if out, err := sign.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign failed: %v\n%s", err, string(out))
	}

	sigPEM, err := os.ReadFile(msgPath + ".sig")
	if err != nil {
		t.Fatalf("read sig: %v", err)
	}

	allowedData := []byte("# comment\nops@romdal namespaces=\"romdal-release\",valid-after=\"20250101\",valid-before=\"20300101\" " + string(pubBytes))
	signers, err := ParseAllowedSigners(allowedData)
	if err != nil {
		t.Fatalf("ParseAllowedSigners failed: %v", err)
	}
	if len(signers) != 1 {
		t.Fatalf("expected 1 signer, got %d", len(signers))
	}

	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	// 1. Valid signature.
	if _, err := VerifySSHSig(msg, sigPEM, "romdal-release", signers, now); err != nil {
		t.Fatalf("VerifySSHSig valid signature failed: %v", err)
	}

	// 2. Wrong namespace rejected.
	if _, err := VerifySSHSig(msg, sigPEM, "other-ns", signers, now); err == nil {
		t.Fatal("expected namespace mismatch error")
	}

	// 3. Tampered message rejected.
	if _, err := VerifySSHSig([]byte(`{"version":"0.2.0","bundle_sha256":"tampered"}`), sigPEM, "romdal-release", signers, now); err == nil {
		t.Fatal("expected tampered message error")
	}

	// 4. Outside validity window rejected.
	if _, err := VerifySSHSig(msg, sigPEM, "romdal-release", signers, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("expected expired signer error")
	}

	// 5. Unknown signer key rejected.
	otherKey := filepath.Join(tmpDir, "other_ed25519")
	if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-f", otherKey).CombinedOutput(); err != nil {
		t.Fatalf("other keygen failed: %v\n%s", err, string(out))
	}
	otherPub, _ := os.ReadFile(otherKey + ".pub")
	otherSigners, err := ParseAllowedSigners([]byte("other@romdal " + string(otherPub)))
	if err != nil {
		t.Fatalf("parse other signer: %v", err)
	}
	if _, err := VerifySSHSig(msg, sigPEM, "romdal-release", otherSigners, now); err == nil {
		t.Fatal("expected unknown signer error")
	}
}
