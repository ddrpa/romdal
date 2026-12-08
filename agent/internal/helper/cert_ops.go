package helper

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"romdal/agent/modules/cert"
	"romdal/agent/pkg/sdk"
	"romdal/pkg/protocol"
)

const (
	certFilename       = "fullchain.pem"
	keyFilename        = "privkey.pem"
	versionsDirName    = "versions"
	currentLinkName     = "current"
	deployLockFileName  = ".deploy.lock"
)

var challengeFilenameRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,128}$`)

// ValidateFilename enforces strict path-traversal protection and built-in regex matching.
func ValidateFilename(name string) error {
	if name == "" || name == "." || name == ".." {
		return sdk.NewError(protocol.ErrInvalidFilename, "filename must not be empty or dot segment")
	}
	if strings.ContainsRune(name, '/') || strings.ContainsRune(name, '\\') || strings.ContainsRune(name, 0) {
		return sdk.NewError(protocol.ErrInvalidFilename, "filename contains illegal path separator or NUL")
	}
	if filepath.Base(name) != name {
		return sdk.NewError(protocol.ErrInvalidFilename, "filename must be a bare base name")
	}
	if !challengeFilenameRegex.MatchString(name) {
		return sdk.NewError(protocol.ErrInvalidFilename, fmt.Sprintf("filename %q does not match allowed pattern", name))
	}
	return nil
}

// CertChallengeMount atomically mounts an ACME/HTTP challenge file.
func CertChallengeMount(cfg Config, ps *PolicyStore, rawParams json.RawMessage) (map[string]any, string, error) {
	cfg.normalize()
	var normDomain string
	params, _, err := sdk.Assemble[cert.ChallengeMountParams](rawParams, func(key string) (map[string]any, error) {
		fields, resolvedDomain, lookupErr := ps.LookupCert(key)
		normDomain = resolvedDomain
		return fields, lookupErr
	})
	if err != nil {
		return nil, normDomain, err
	}
	if protocol.IsWildcardDomain(normDomain) {
		return nil, normDomain, sdk.NewError(protocol.ErrInvalidRequest, "wildcard domain is not allowed for cert.challenge.mount")
	}
	if err := ValidateFilename(params.FileName); err != nil {
		return nil, normDomain, err
	}
	mode := params.FileMode
	if mode == 0 {
		mode = 0644
	}
	dest := filepath.Join(params.ChallengeDir, params.FileName)
	if err := atomicWriteNoSymlink(dest, []byte(params.TokenBody), mode, params.ChallengeOwner, cfg.ChownFunc); err != nil {
		return nil, normDomain, err
	}
	return map[string]any{
		"domain": normDomain,
		"path":   dest,
		"bytes":  len(params.TokenBody),
	}, normDomain, nil
}

// CertChallengeCleanup safely removes an expired challenge file after verifying it is not a symlink.
func CertChallengeCleanup(cfg Config, ps *PolicyStore, rawParams json.RawMessage) (map[string]any, string, error) {
	cfg.normalize()
	var normDomain string
	params, _, err := sdk.Assemble[cert.ChallengeCleanupParams](rawParams, func(key string) (map[string]any, error) {
		fields, resolvedDomain, lookupErr := ps.LookupCert(key)
		normDomain = resolvedDomain
		return fields, lookupErr
	})
	if err != nil {
		return nil, normDomain, err
	}
	if protocol.IsWildcardDomain(normDomain) {
		return nil, normDomain, sdk.NewError(protocol.ErrInvalidRequest, "wildcard domain is not allowed for cert.challenge.cleanup")
	}
	if err := ValidateFilename(params.FileName); err != nil {
		return nil, normDomain, err
	}
	if err := ensureRealDir(params.ChallengeDir); err != nil {
		return nil, normDomain, err
	}
	dest := filepath.Join(params.ChallengeDir, params.FileName)
	fi, err := os.Lstat(dest)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]any{"domain": normDomain, "path": dest, "removed": false}, normDomain, nil
		}
		return nil, normDomain, sdk.NewError(protocol.ErrInternal, err.Error())
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, normDomain, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("refusing to remove non-regular file or symlink %q", dest))
	}
	if err := os.Remove(dest); err != nil {
		return nil, normDomain, sdk.NewError(protocol.ErrInternal, err.Error())
	}
	return map[string]any{"domain": normDomain, "path": dest, "removed": true}, normDomain, nil
}

// CertDeploy validates X.509 certificate & private key match, verifies SAN coverage,
// writes an immutable versioned directory (<cert_dir>/versions/<N>/), atomically switches
// versions/current via a single rename(2), and maintains static root relative symlinks.
func CertDeploy(cfg Config, ps *PolicyStore, rawParams json.RawMessage) (map[string]any, string, error) {
	cfg.normalize()
	var normDomain string
	params, _, err := sdk.Assemble[cert.CertDeployParams](rawParams, func(key string) (map[string]any, error) {
		fields, resolvedDomain, lookupErr := ps.LookupCert(key)
		normDomain = resolvedDomain
		return fields, lookupErr
	})
	if err != nil {
		return nil, normDomain, err
	}
	leafCert, err := validateCertAndKey(params.FullchainPEM, params.PrivateKeyPEM)
	if err != nil {
		return nil, normDomain, err
	}
	if err := validateCertDomains(leafCert, normDomain, params.Domains); err != nil {
		return nil, normDomain, err
	}
	certDir, err := validateCertDir(params.CertDir)
	if err != nil {
		return nil, normDomain, err
	}

	dirMode := dirModeForOwner(params.CertOwner)
	if err := ensureRealDirOrCreate(certDir, dirMode, params.CertOwner, cfg.ChownFunc); err != nil {
		return nil, normDomain, err
	}

	lockFile, err := acquireDeployLock(certDir)
	if err != nil {
		return nil, normDomain, err
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}()

	versionsDir := filepath.Join(certDir, versionsDirName)
	if err := ensureRealDirOrCreate(versionsDir, dirMode, params.CertOwner, cfg.ChownFunc); err != nil {
		return nil, normDomain, err
	}

	certLinkPath := filepath.Join(certDir, certFilename)
	keyLinkPath := filepath.Join(certDir, keyFilename)
	certRelTarget := filepath.Join(versionsDirName, currentLinkName, certFilename)
	keyRelTarget := filepath.Join(versionsDirName, currentLinkName, keyFilename)

	certLinkExists, err := inspectRootSymlink(certLinkPath, certRelTarget)
	if err != nil {
		return nil, normDomain, err
	}
	keyLinkExists, err := inspectRootSymlink(keyLinkPath, keyRelTarget)
	if err != nil {
		return nil, normDomain, err
	}

	prevVersion, versions, err := scanVersionsDir(versionsDir)
	if err != nil {
		return nil, normDomain, err
	}
	maxVersion := prevVersion
	if len(versions) > 0 && versions[len(versions)-1] > maxVersion {
		maxVersion = versions[len(versions)-1]
	}
	nextVersion := maxVersion + 1

	randSuffix, err := randomHexSuffix()
	if err != nil {
		return nil, normDomain, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("generate staging suffix: %v", err))
	}
	stagingDir := filepath.Join(versionsDir, fmt.Sprintf(".staging-%d-%s", os.Getpid(), randSuffix))
	if err := os.Mkdir(stagingDir, 0700); err != nil {
		return nil, normDomain, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("create staging dir: %v", err))
	}
	stagingMoved := false
	defer func() {
		if !stagingMoved {
			_ = os.RemoveAll(stagingDir)
		}
	}()

	if err := writeNewFileStrict(filepath.Join(stagingDir, certFilename), []byte(params.FullchainPEM), 0644, params.CertOwner, cfg.ChownFunc); err != nil {
		return nil, normDomain, err
	}
	if err := writeNewFileStrict(filepath.Join(stagingDir, keyFilename), []byte(params.PrivateKeyPEM), 0600, params.CertOwner, cfg.ChownFunc); err != nil {
		return nil, normDomain, err
	}
	if err := chmodChownSyncDir(stagingDir, dirMode, params.CertOwner, cfg.ChownFunc); err != nil {
		return nil, normDomain, err
	}

	versionDir := filepath.Join(versionsDir, strconv.Itoa(nextVersion))
	if err := os.Rename(stagingDir, versionDir); err != nil {
		return nil, normDomain, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("promote staging version dir: %v", err))
	}
	stagingMoved = true
	syncDir(versionsDir)

	currentLink := filepath.Join(versionsDir, currentLinkName)
	createdCertLink := false
	createdKeyLink := false

	rollback := func() error {
		var rbErrs []error
		if createdKeyLink {
			if rmErr := os.Remove(keyLinkPath); rmErr != nil && !os.IsNotExist(rmErr) {
				rbErrs = append(rbErrs, rmErr)
			}
		}
		if createdCertLink {
			if rmErr := os.Remove(certLinkPath); rmErr != nil && !os.IsNotExist(rmErr) {
				rbErrs = append(rbErrs, rmErr)
			}
		}
		if createdCertLink || createdKeyLink {
			syncDir(certDir)
		}
		if prevVersion > 0 {
			if swErr := atomicSymlinkReplace(currentLink, strconv.Itoa(prevVersion)); swErr != nil {
				rbErrs = append(rbErrs, swErr)
			}
		} else {
			if rmErr := os.Remove(currentLink); rmErr != nil && !os.IsNotExist(rmErr) {
				rbErrs = append(rbErrs, rmErr)
			}
		}
		if rmErr := os.RemoveAll(versionDir); rmErr != nil {
			rbErrs = append(rbErrs, rmErr)
		}
		syncDir(versionsDir)
		return errors.Join(rbErrs...)
	}

	if err := atomicSymlinkReplace(currentLink, strconv.Itoa(nextVersion)); err != nil {
		_ = os.RemoveAll(versionDir)
		syncDir(versionsDir)
		return nil, normDomain, err
	}
	if !certLinkExists {
		if err := atomicSymlinkReplace(certLinkPath, certRelTarget); err != nil {
			_ = rollback()
			return nil, normDomain, err
		}
		createdCertLink = true
	}
	if !keyLinkExists {
		if err := atomicSymlinkReplace(keyLinkPath, keyRelTarget); err != nil {
			_ = rollback()
			return nil, normDomain, err
		}
		createdKeyLink = true
	}

	return map[string]any{
		"domain":           normDomain,
		"matched_domains":  params.Domains,
		"cert_dir":         certDir,
		"version":          nextVersion,
		"previous_version": prevVersion,
		"current_link":     currentLink,
		"version_dir":      versionDir,
		"cert_path":        certLinkPath,
		"key_path":         keyLinkPath,
	}, normDomain, nil
}

// CertRollback atomically switches versions/current back to target_version (or the latest version
// strictly below current when target_version is 0) while preserving all version directories.
func CertRollback(cfg Config, ps *PolicyStore, rawParams json.RawMessage) (map[string]any, string, error) {
	cfg.normalize()
	var normDomain string
	params, _, err := sdk.Assemble[cert.CertRollbackParams](rawParams, func(key string) (map[string]any, error) {
		fields, resolvedDomain, lookupErr := ps.LookupCert(key)
		normDomain = resolvedDomain
		return fields, lookupErr
	})
	if err != nil {
		return nil, normDomain, err
	}
	if params.TargetVersion < 0 {
		return nil, normDomain, sdk.NewError(protocol.ErrInvalidRequest, "target_version must be >= 0")
	}
	certDir, err := validateCertDir(params.CertDir)
	if err != nil {
		return nil, normDomain, err
	}
	if err := ensureRealDir(certDir); err != nil {
		return nil, normDomain, err
	}

	lockFile, err := acquireDeployLock(certDir)
	if err != nil {
		return nil, normDomain, err
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}()

	versionsDir := filepath.Join(certDir, versionsDirName)
	if err := ensureRealDir(versionsDir); err != nil {
		return nil, normDomain, err
	}
	certLinkPath := filepath.Join(certDir, certFilename)
	keyLinkPath := filepath.Join(certDir, keyFilename)
	certRelTarget := filepath.Join(versionsDirName, currentLinkName, certFilename)
	keyRelTarget := filepath.Join(versionsDirName, currentLinkName, keyFilename)

	if _, err := inspectRootSymlink(certLinkPath, certRelTarget); err != nil {
		return nil, normDomain, err
	}
	if _, err := inspectRootSymlink(keyLinkPath, keyRelTarget); err != nil {
		return nil, normDomain, err
	}

	currentVersion, versions, err := scanVersionsDir(versionsDir)
	if err != nil {
		return nil, normDomain, err
	}
	if currentVersion == 0 {
		return nil, normDomain, sdk.NewError(protocol.ErrRollbackUnavailable, "no active certificate version to roll back")
	}

	targetVersion := params.TargetVersion
	if targetVersion > 0 {
		found := false
		for _, v := range versions {
			if v == targetVersion {
				found = true
				break
			}
		}
		if !found {
			return nil, normDomain, sdk.NewError(protocol.ErrRollbackUnavailable, fmt.Sprintf("target certificate version %d does not exist", targetVersion))
		}
	} else {
		for i := len(versions) - 1; i >= 0; i-- {
			if versions[i] < currentVersion {
				targetVersion = versions[i]
				break
			}
		}
		if targetVersion == 0 {
			return nil, normDomain, sdk.NewError(protocol.ErrRollbackUnavailable, fmt.Sprintf("no previous certificate version available before version %d", currentVersion))
		}
	}

	targetDir := filepath.Join(versionsDir, strconv.Itoa(targetVersion))
	if err := ensureRealDir(targetDir); err != nil {
		return nil, normDomain, err
	}
	for _, fname := range []string{certFilename, keyFilename} {
		p := filepath.Join(targetDir, fname)
		fi, statErr := os.Lstat(p)
		if statErr != nil {
			return nil, normDomain, sdk.NewError(protocol.ErrRollbackUnavailable, fmt.Sprintf("target version %d missing %s: %v", targetVersion, fname, statErr))
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, normDomain, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("target version file %q must be a regular non-symlink file", p))
		}
	}

	currentLink := filepath.Join(versionsDir, currentLinkName)
	if targetVersion != currentVersion {
		if err := atomicSymlinkReplace(currentLink, strconv.Itoa(targetVersion)); err != nil {
			return nil, normDomain, err
		}
	}

	return map[string]any{
		"domain":           normDomain,
		"matched_domains":  params.Domains,
		"cert_dir":         certDir,
		"previous_version": currentVersion,
		"version":          targetVersion,
		"current_link":     currentLink,
		"version_dir":      targetDir,
		"cert_path":        certLinkPath,
		"key_path":         keyLinkPath,
	}, normDomain, nil
}

func validateCertAndKey(fullchainPEM, privateKeyPEM string) (*x509.Certificate, error) {
	// Parse every certificate in the chain and capture the leaf certificate.
	rest := []byte(fullchainPEM)
	var leafCert *x509.Certificate
	certCount := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, sdk.NewError(protocol.ErrCertKeyMismatch, fmt.Sprintf("unexpected PEM block %q in fullchain_pem", block.Type))
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, sdk.NewError(protocol.ErrCertKeyMismatch, fmt.Sprintf("invalid X.509 certificate: %v", err))
		}
		if certCount == 0 {
			leafCert = parsed
		}
		certCount++
	}
	if certCount == 0 || leafCert == nil {
		return nil, sdk.NewError(protocol.ErrCertKeyMismatch, "no certificates found in fullchain_pem")
	}

	// Verify leaf certificate public key matches private key.
	if _, err := tls.X509KeyPair([]byte(fullchainPEM), []byte(privateKeyPEM)); err != nil {
		return nil, sdk.NewError(protocol.ErrCertKeyMismatch, fmt.Sprintf("certificate and private key mismatch: %v", err))
	}
	return leafCert, nil
}

func validateCertDomains(leaf *x509.Certificate, requestedDomain string, policyDomains []string) error {
	if leaf == nil || len(leaf.DNSNames) == 0 {
		return sdk.NewError(protocol.ErrCertDomainMismatch, "leaf certificate must include DNS SANs")
	}
	if !certCoversDomain(leaf, requestedDomain) {
		return sdk.NewError(protocol.ErrCertDomainMismatch, fmt.Sprintf("certificate SANs %v do not cover requested domain %q", leaf.DNSNames, requestedDomain))
	}
	for _, pd := range policyDomains {
		if !certCoversDomain(leaf, pd) {
			return sdk.NewError(protocol.ErrCertDomainMismatch, fmt.Sprintf("certificate SANs %v do not cover policy domain %q", leaf.DNSNames, pd))
		}
	}
	return nil
}

func certCoversDomain(leaf *x509.Certificate, domain string) bool {
	d := protocol.NormalizeDomain(domain)
	if d == "" {
		return false
	}
	if protocol.IsWildcardDomain(d) {
		for _, san := range leaf.DNSNames {
			if protocol.NormalizeDomain(san) == d {
				return true
			}
		}
		return false
	}
	return leaf.VerifyHostname(d) == nil
}

func scanVersionsDir(versionsDir string) (int, []int, error) {
	entries, err := os.ReadDir(versionsDir)
	if err != nil {
		return 0, nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("read versions dir %q: %v", versionsDir, err))
	}
	var versions []int
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || name == currentLinkName {
			continue
		}
		v, ok := parseVersionName(name)
		if !ok {
			continue
		}
		fi, err := os.Lstat(filepath.Join(versionsDir, name))
		if err != nil {
			return 0, nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("lstat version %q: %v", name, err))
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return 0, nil, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("version entry %q must be a real directory", filepath.Join(versionsDir, name)))
		}
		versions = append(versions, v)
	}
	sort.Ints(versions)

	currentLink := filepath.Join(versionsDir, currentLinkName)
	fi, err := os.Lstat(currentLink)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, versions, nil
		}
		return 0, nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("lstat %q: %v", currentLink, err))
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return 0, nil, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("%q must be a symlink", currentLink))
	}
	target, err := os.Readlink(currentLink)
	if err != nil {
		return 0, nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("readlink %q: %v", currentLink, err))
	}
	currVersion, ok := parseVersionName(target)
	if !ok {
		return 0, nil, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("%q target %q must be a canonical positive integer version", currentLink, target))
	}
	tfi, err := os.Lstat(filepath.Join(versionsDir, target))
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("%q target version directory %q does not exist", currentLink, target))
		}
		return 0, nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("lstat %q target: %v", currentLink, err))
	}
	if tfi.Mode()&os.ModeSymlink != 0 || !tfi.IsDir() {
		return 0, nil, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("%q target %q must be a real directory", currentLink, target))
	}
	return currVersion, versions, nil
}

func ensureRealDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("target directory %q must be absolute", dir))
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("stat directory %q: %v", dir, err))
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("target directory %q must be a real directory (not symlink)", dir))
	}
	return nil
}

func validateCertDir(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !filepath.IsAbs(raw) {
		return "", sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("cert_dir %q must be absolute", raw))
	}
	clean := filepath.Clean(raw)
	if clean == "/" {
		return "", sdk.NewError(protocol.ErrInvalidRequest, "cert_dir must not be root '/'")
	}
	return clean, nil
}

func dirModeForOwner(owner string) os.FileMode {
	if strings.TrimSpace(owner) != "" {
		return 0750
	}
	return 0755
}

func chmodChownSyncDir(dir string, mode os.FileMode, owner string, chownFn func(*os.File, string) error) error {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("directory %q is a symlink or non-directory", dir))
		}
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("open directory %q: %v", dir, err))
	}
	defer f.Close()

	if err := f.Chmod(mode); err != nil {
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("chmod directory %q: %v", dir, err))
	}
	if chownFn != nil && strings.TrimSpace(owner) != "" {
		if err := chownFn(f, owner); err != nil {
			return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("chown directory %q: %v", dir, err))
		}
	}
	if err := f.Sync(); err != nil {
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("fsync directory %q: %v", dir, err))
	}
	return nil
}

func ensureRealDirOrCreate(dir string, mode os.FileMode, owner string, chownFn func(*os.File, string) error) error {
	fi, err := os.Lstat(dir)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("target directory %q must be a real directory (not symlink)", dir))
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("stat directory %q: %v", dir, err))
	}

	parent := filepath.Dir(dir)
	if err := ensureRealDir(parent); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		if os.IsExist(err) {
			fi2, statErr := os.Lstat(dir)
			if statErr != nil {
				return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("stat directory %q: %v", dir, statErr))
			}
			if fi2.Mode()&os.ModeSymlink != 0 || !fi2.IsDir() {
				return sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("target directory %q must be a real directory (not symlink)", dir))
			}
			return nil
		}
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("create directory %q: %v", dir, err))
	}
	if err := chmodChownSyncDir(dir, mode, owner, chownFn); err != nil {
		_ = os.Remove(dir)
		return err
	}
	syncDir(parent)
	return nil
}

func acquireDeployLock(certDir string) (*os.File, error) {
	lockPath := filepath.Join(certDir, deployLockFileName)
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("deploy lock %q must not be a symlink", lockPath))
		}
		return nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("open deploy lock %q: %v", lockPath, err))
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("flock %q: %v", lockPath, err))
	}
	return f, nil
}

func inspectRootSymlink(linkPath, expectedTarget string) (bool, error) {
	fi, err := os.Lstat(linkPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("lstat %q: %v", linkPath, err))
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return false, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("existing path %q must be a symlink to %q", linkPath, expectedTarget))
	}
	target, err := os.Readlink(linkPath)
	if err != nil {
		return false, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("readlink %q: %v", linkPath, err))
	}
	if target != expectedTarget {
		return false, sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("existing symlink %q points to %q, expected %q", linkPath, target, expectedTarget))
	}
	return true, nil
}

func parseVersionName(name string) (int, bool) {
	v, err := strconv.Atoi(name)
	if err != nil || v <= 0 || strconv.Itoa(v) != name {
		return 0, false
	}
	return v, true
}

func randomHexSuffix() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func writeNewFileStrict(path string, data []byte, mode os.FileMode, owner string, chownFn func(*os.File, string) error) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("create file %q: %v", path, err))
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("write file %q: %v", path, err))
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("chmod file %q: %v", path, err))
	}
	if chownFn != nil && strings.TrimSpace(owner) != "" {
		if err := chownFn(f, owner); err != nil {
			_ = f.Close()
			return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("chown file %q: %v", path, err))
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("fsync file %q: %v", path, err))
	}
	if err := f.Close(); err != nil {
		return sdk.NewError(protocol.ErrInternal, err.Error())
	}
	return nil
}

func atomicSymlinkReplace(linkPath, target string) error {
	dir := filepath.Dir(linkPath)
	suffix, err := randomHexSuffix()
	if err != nil {
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("generate symlink suffix: %v", err))
	}
	tmpLink := filepath.Join(dir, fmt.Sprintf(".%s.romdal-tmp-%d-%s", filepath.Base(linkPath), os.Getpid(), suffix))
	if err := os.Symlink(target, tmpLink); err != nil {
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("create temp symlink %q: %v", tmpLink, err))
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpLink)
		}
	}()
	if err := os.Rename(tmpLink, linkPath); err != nil {
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("rename symlink %q: %v", linkPath, err))
	}
	cleanup = false
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func atomicWriteNoSymlink(dest string, data []byte, mode os.FileMode, owner string, chownFn func(*os.File, string) error) error {
	dir := filepath.Dir(dest)
	if err := ensureRealDir(dir); err != nil {
		return err
	}
	// Check destination is not a symlink if it already exists.
	if fi, err := os.Lstat(dest); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("refusing to overwrite symlink or non-regular file %q", dest))
		}
	} else if !os.IsNotExist(err) {
		return sdk.NewError(protocol.ErrInternal, err.Error())
	}

	tmpPath := filepath.Join(dir, fmt.Sprintf(".%s.romdal-tmp-%d", filepath.Base(dest), os.Getpid()))
	_ = os.Remove(tmpPath)
	// Open with exact target mode from creation (so 0600 private keys are never readable at any instant).
	f, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("create temp file: %v", err))
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("write temp file: %v", err))
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("chmod temp file: %v", err))
	}
	if chownFn != nil && owner != "" {
		if err := chownFn(f, owner); err != nil {
			_ = f.Close()
			return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("chown temp file: %v", err))
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("fsync temp file: %v", err))
	}
	if err := f.Close(); err != nil {
		return sdk.NewError(protocol.ErrInternal, err.Error())
	}

	// Re-check destination just before rename to narrow TOCTOU window.
	if fi, err := os.Lstat(dest); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return sdk.NewError(protocol.ErrSymlinkRejected, fmt.Sprintf("destination %q became a symlink", dest))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return sdk.NewError(protocol.ErrInternal, err.Error())
	}

	if err := os.Rename(tmpPath, dest); err != nil {
		return sdk.NewError(protocol.ErrInternal, fmt.Sprintf("rename temp file: %v", err))
	}
	cleanup = false

	syncDir(dir)
	return nil
}
