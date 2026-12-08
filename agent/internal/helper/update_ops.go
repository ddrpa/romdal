package helper

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"romdal/agent/pkg/sdk"
	"romdal/pkg/logging"
	"romdal/pkg/protocol"
	"romdal/pkg/version"
)

const (
	maxManifestBytes = 1 << 20  // 1MB
	maxSigBytes      = 64 << 10 // 64KB
	maxBundleBytes   = 64 << 20 // 64MB
	releaseNamespace = "romdal-release"
)

// PendingVerifyState tracks self-update health verification attempts.
type PendingVerifyState struct {
	TargetVersion   string `json:"target_version"`
	PreviousVersion string `json:"previous_version"`
	BootAttempts    int    `json:"boot_attempts"`
	UpdatedAt       string `json:"updated_at"`
}

// SelfUpdate performs anti-TOCTOU in-memory OpenSSH verification, strict SemVer anti-downgrade,
// tar extraction hardening, pre-flight --self-check, rollback snapshot, and atomic binary swap.
func SelfUpdate(cfg Config, rawParams json.RawMessage) (map[string]any, error) {
	cfg.normalize()

	var p protocol.SelfUpdateIPCParams
	dec := json.NewDecoder(bytes.NewReader(rawParams))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("invalid self_update params: %v", err))
	}
	if p.BundleFile == "" || p.ManifestFile == "" || p.SigFile == "" {
		return nil, sdk.NewError(protocol.ErrInvalidRequest, "bundle_file, manifest_file, and sig_file are required")
	}

	// Read all staging files into memory once (eliminates TOCTOU from untrusted romdal user).
	manifestBytes, err := readStagingFile(cfg.StagingDir, p.ManifestFile, maxManifestBytes)
	if err != nil {
		return nil, err
	}
	sigBytes, err := readStagingFile(cfg.StagingDir, p.SigFile, maxSigBytes)
	if err != nil {
		return nil, err
	}
	bundleBytes, err := readStagingFile(cfg.StagingDir, p.BundleFile, maxBundleBytes)
	if err != nil {
		return nil, err
	}

	// Verify OpenSSH SSHSIG signature on manifest.json.
	signersData, err := os.ReadFile(cfg.AllowedSignersPath)
	if err != nil {
		return nil, sdk.NewError(protocol.ErrSigInvalid, fmt.Sprintf("read allowed_signers: %v", err))
	}
	signers, err := protocol.ParseAllowedSigners(signersData)
	if err != nil {
		return nil, sdk.NewError(protocol.ErrSigInvalid, fmt.Sprintf("parse allowed_signers: %v", err))
	}
	signer, err := protocol.VerifySSHSig(manifestBytes, sigBytes, releaseNamespace, signers, cfg.NowFunc())
	if err != nil {
		return nil, sdk.NewError(protocol.ErrSigInvalid, err.Error())
	}

	// Parse manifest and enforce anti-downgrade SemVer check.
	var manifest protocol.ReleaseManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("parse manifest.json: %v", err))
	}
	cmp, err := version.CompareSemVer(manifest.Version, version.Version)
	if err != nil {
		return nil, sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("invalid manifest version %q: %v", manifest.Version, err))
	}
	if cmp <= 0 {
		return nil, sdk.NewError(protocol.ErrDowngradeRejected, fmt.Sprintf("target version %s must be strictly greater than current %s", manifest.Version, version.Version))
	}

	// Verify archive SHA-256.
	bundleSum := sha256.Sum256(bundleBytes)
	if !strings.EqualFold(hex.EncodeToString(bundleSum[:]), manifest.BundleSHA256) {
		return nil, sdk.NewError(protocol.ErrHashMismatch, "bundle sha256 mismatch")
	}

	// Extract safely in root-only temp directory and verify per-file hashes.
	extractDir, err := os.MkdirTemp("", "romdal-update-*")
	if err != nil {
		return nil, sdk.NewError(protocol.ErrInternal, err.Error())
	}
	defer os.RemoveAll(extractDir)
	_ = os.Chmod(extractDir, 0700)

	if err := extractAndVerifyBundle(bundleBytes, extractDir, manifest.Files); err != nil {
		return nil, err
	}

	newAgent := filepath.Join(extractDir, "romdal-agent")
	newHelper := filepath.Join(extractDir, "romdal-helper")
	if _, err := os.Stat(newAgent); err != nil {
		return nil, sdk.NewError(protocol.ErrHashMismatch, "bundle missing romdal-agent")
	}
	if _, err := os.Stat(newHelper); err != nil {
		return nil, sdk.NewError(protocol.ErrHashMismatch, "bundle missing romdal-helper")
	}
	_ = os.Chmod(newAgent, 0755)
	_ = os.Chmod(newHelper, 0755)

	// Pre-flight check BEFORE touching production binaries.
	if err := cfg.PreflightRunner(newHelper, newAgent); err != nil {
		return nil, sdk.NewError(protocol.ErrPreflightFailed, fmt.Sprintf("pre-flight check failed: %v", err))
	}

	// Backup current binaries to rollback directory.
	if err := backupForRollback(cfg); err != nil {
		return nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("backup rollback snapshot: %v", err))
	}

	// Write pending_verify.json with boot_attempts=0.
	pending := PendingVerifyState{
		TargetVersion:   manifest.Version,
		PreviousVersion: version.Version,
		BootAttempts:    0,
		UpdatedAt:       cfg.NowFunc().UTC().Format(time.RFC3339),
	}
	if err := writePendingVerify(cfg.PendingVerifyPath, pending); err != nil {
		return nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("write pending_verify: %v", err))
	}

	// Atomically replace binaries via same-filesystem rename (prevents ETXTBSY).
	if err := replaceFileAtomic(newHelper, cfg.HelperBinPath, 0755); err != nil {
		return nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("replace helper binary: %v", err))
	}
	if err := replaceFileAtomic(newAgent, cfg.AgentBinPath, 0755); err != nil {
		_ = Rollback(cfg)
		return nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("replace agent binary: %v", err))
	}

	return map[string]any{
		"target_version":     manifest.Version,
		"previous_version":   version.Version,
		"signer_fingerprint": signer.Fingerprint,
		"pending_verify":     true,
	}, nil
}

// VerifyHealth checks local policy integrity and commits a pending self-update when healthy.
// Attempt counting and automatic rollback on repeated boot failures are handled solely by romdal-boot-guard.sh.
func VerifyHealth(cfg Config) (protocol.VerifyHealthResponse, error) {
	cfg.normalize()
	resp := protocol.VerifyHealthResponse{
		Version: version.Version,
	}

	_, hasPending, err := readPendingVerify(cfg.PendingVerifyPath)
	if err != nil {
		return resp, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("read pending_verify: %v", err))
	}

	if _, policyErr := LoadPolicies(cfg); policyErr != nil {
		return resp, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("health check failed: %v", policyErr))
	}

	resp.Healthy = true
	if hasPending {
		if err := os.Remove(cfg.PendingVerifyPath); err != nil && !os.IsNotExist(err) {
			return resp, sdk.NewError(protocol.ErrInternal, err.Error())
		}
		resp.Committed = true
	}
	return resp, nil
}

// Rollback restores the previous binaries snapshot from RollbackDir.
func Rollback(cfg Config) error {
	cfg.normalize()
	rbHelper := filepath.Join(cfg.RollbackDir, "romdal-helper")
	rbAgent := filepath.Join(cfg.RollbackDir, "romdal-agent")

	if _, err := os.Stat(rbHelper); err == nil {
		if err := copyAtomic(rbHelper, cfg.HelperBinPath, 0755); err != nil {
			return err
		}
	}
	if _, err := os.Stat(rbAgent); err == nil {
		if err := copyAtomic(rbAgent, cfg.AgentBinPath, 0755); err != nil {
			return err
		}
	}
	_ = os.Remove(cfg.PendingVerifyPath)

	cfg.Logger.Log(logging.Entry{
		Level:  logging.LevelCritical,
		Action: "sys.rollback",
		Result: "ROLLED_BACK",
		Msg:    "self-update failed health verification; rolled back to previous snapshot",
	})
	return nil
}

func readStagingFile(stagingDir, bareName string, maxBytes int64) ([]byte, error) {
	if bareName == "" || bareName == "." || bareName == ".." || strings.ContainsRune(bareName, '/') || strings.ContainsRune(bareName, '\\') || filepath.Base(bareName) != bareName {
		return nil, sdk.NewError(protocol.ErrInvalidFilename, fmt.Sprintf("invalid staging filename %q", bareName))
	}
	if err := ensureRealDir(stagingDir); err != nil {
		return nil, err
	}
	p := filepath.Join(stagingDir, bareName)
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("stat staging file %q: %v", bareName, err))
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("staging file %q must be a regular non-symlink file", bareName))
	}
	if fi.Size() > maxBytes {
		return nil, sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("staging file %q exceeds max size %d", bareName, maxBytes))
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, sdk.NewError(protocol.ErrInternal, err.Error())
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, sdk.NewError(protocol.ErrInternal, err.Error())
	}
	if int64(len(data)) > maxBytes {
		return nil, sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("staging file %q exceeds max size", bareName))
	}
	return data, nil
}

func extractAndVerifyBundle(bundleBytes []byte, destDir string, expectedHashes map[string]string) error {
	gz, err := gzip.NewReader(bytes.NewReader(bundleBytes))
	if err != nil {
		return sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("invalid gzip bundle: %v", err))
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	seen := make(map[string]bool)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("corrupt tar entry: %v", err))
		}

		cleanName := filepath.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if cleanName == "." {
			continue
		}
		if filepath.IsAbs(cleanName) || strings.HasPrefix(cleanName, "..") || strings.Contains(cleanName, "../") {
			return sdk.NewError(protocol.ErrInvalidFilename, fmt.Sprintf("unsafe tar path %q", hdr.Name))
		}
		if !isAllowedBundlePath(cleanName) {
			return sdk.NewError(protocol.ErrInvalidFilename, fmt.Sprintf("disallowed tar entry %q", cleanName))
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(filepath.Join(destDir, cleanName), 0755); err != nil {
				return sdk.NewError(protocol.ErrInternal, err.Error())
			}
		case tar.TypeReg:
			// Reject SUID/SGID bits.
			if hdr.Mode&(04000|02000) != 0 {
				return sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("tar entry %q has SUID/SGID bit", cleanName))
			}
			content, err := io.ReadAll(io.LimitReader(tr, maxBundleBytes))
			if err != nil {
				return sdk.NewError(protocol.ErrInternal, err.Error())
			}
			if expected, ok := expectedHashes[cleanName]; ok {
				sum := sha256.Sum256(content)
				if !strings.EqualFold(hex.EncodeToString(sum[:]), expected) {
					return sdk.NewError(protocol.ErrHashMismatch, fmt.Sprintf("file %q sha256 mismatch", cleanName))
				}
				seen[cleanName] = true
			} else if len(expectedHashes) > 0 {
				return sdk.NewError(protocol.ErrHashMismatch, fmt.Sprintf("unexpected file %q not in manifest", cleanName))
			}

			targetPath := filepath.Join(destDir, cleanName)
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return sdk.NewError(protocol.ErrInternal, err.Error())
			}
			if err := os.WriteFile(targetPath, content, 0644); err != nil {
				return sdk.NewError(protocol.ErrInternal, err.Error())
			}
		default:
			return sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("unsupported tar entry type %v for %q", hdr.Typeflag, cleanName))
		}
	}

	for reqFile := range expectedHashes {
		if !seen[reqFile] {
			return sdk.NewError(protocol.ErrHashMismatch, fmt.Sprintf("manifest file %q missing from bundle", reqFile))
		}
	}
	return nil
}

func isAllowedBundlePath(rel string) bool {
	return rel == "romdal-agent" || rel == "romdal-helper" || rel == "manifest.json"
}

func defaultRunPreflight(newHelperPath, newAgentPath string) error {
	if out, err := exec.Command(newHelperPath, "--self-check").CombinedOutput(); err != nil {
		return fmt.Errorf("new helper --self-check: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command(newAgentPath, "--self-check").CombinedOutput(); err != nil {
		return fmt.Errorf("new agent --self-check: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func backupForRollback(cfg Config) error {
	if err := os.MkdirAll(cfg.RollbackDir, 0700); err != nil {
		return err
	}
	if _, err := os.Stat(cfg.HelperBinPath); err == nil {
		if err := copyAtomic(cfg.HelperBinPath, filepath.Join(cfg.RollbackDir, "romdal-helper"), 0755); err != nil {
			return err
		}
	}
	if _, err := os.Stat(cfg.AgentBinPath); err == nil {
		if err := copyAtomic(cfg.AgentBinPath, filepath.Join(cfg.RollbackDir, "romdal-agent"), 0755); err != nil {
			return err
		}
	}
	return nil
}

func writePendingVerify(path string, st PendingVerifyState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteNoSymlink(path, b, 0600, "", nil)
}

func readPendingVerify(path string) (PendingVerifyState, bool, error) {
	var st PendingVerifyState
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, false, nil
		}
		return st, false, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, true, err
	}
	return st, true, nil
}

func replaceFileAtomic(src, dst string, mode os.FileMode) error {
	return copyAtomic(src, dst, mode)
}

func copyAtomic(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	return atomicWriteNoSymlink(dst, data, mode, "", nil)
}
