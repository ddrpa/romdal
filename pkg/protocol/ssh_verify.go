package protocol

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const sshSigMagic = "SSHSIG"

// AllowedSigner represents one parsed entry in an OpenSSH allowed_signers file.
type AllowedSigner struct {
	Principals  []string
	Namespaces  []string
	ValidAfter  *time.Time
	ValidBefore *time.Time
	CertAuth    bool
	PublicKey   ssh.PublicKey
	Fingerprint string
}

// ParseAllowedSigners parses an OpenSSH allowed_signers file.
// Format: <principals> [<options>] <key-type> <base64-key> [<comment>]
func ParseAllowedSigners(data []byte) ([]AllowedSigner, error) {
	var signers []AllowedSigner
	lines := strings.Split(string(data), "\n")
	for lineNo, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		principalsToken, rest := splitFirstToken(line)
		if principalsToken == "" || rest == "" {
			return nil, fmt.Errorf("allowed_signers line %d: malformed entry", lineNo+1)
		}
		principals := strings.Split(principalsToken, ",")

		var optsStr string
		if !looksLikeSSHKeyType(rest) {
			optsStr, rest = splitOptionsToken(rest)
			if rest == "" {
				return nil, fmt.Errorf("allowed_signers line %d: missing public key", lineNo+1)
			}
		}

		pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rest))
		if err != nil {
			return nil, fmt.Errorf("allowed_signers line %d: parse public key: %w", lineNo+1, err)
		}

		signer := AllowedSigner{
			Principals:  principals,
			PublicKey:   pubKey,
			Fingerprint: ssh.FingerprintSHA256(pubKey),
		}
		if optsStr != "" {
			if err := parseAllowedSignerOptions(optsStr, &signer); err != nil {
				return nil, fmt.Errorf("allowed_signers line %d: %w", lineNo+1, err)
			}
		}
		signers = append(signers, signer)
	}
	return signers, nil
}

func splitFirstToken(s string) (string, string) {
	s = strings.TrimSpace(s)
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			return s[:i], strings.TrimSpace(s[i+1:])
		}
	}
	return s, ""
}

func looksLikeSSHKeyType(s string) bool {
	tok, _ := splitFirstToken(s)
	switch {
	case strings.HasPrefix(tok, "ssh-"),
		strings.HasPrefix(tok, "ecdsa-sha2-"),
		strings.HasPrefix(tok, "sk-"):
		return true
	default:
		return false
	}
}

func splitOptionsToken(s string) (string, string) {
	s = strings.TrimSpace(s)
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (ch == ' ' || ch == '\t') {
			return s[:i], strings.TrimSpace(s[i+1:])
		}
	}
	return s, ""
}

func parseAllowedSignerOptions(opts string, signer *AllowedSigner) error {
	// Comma-separated options, possibly with quoted values.
	var parts []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(opts); i++ {
		ch := opts[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if ch == ',' && !inQuote {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}

	for _, opt := range parts {
		opt = strings.TrimSpace(opt)
		if opt == "" {
			continue
		}
		if opt == "cert-authority" {
			signer.CertAuth = true
			continue
		}
		kv := strings.SplitN(opt, "=", 2)
		if len(kv) != 2 {
			return fmt.Errorf("unknown option %q", opt)
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		val := strings.TrimSpace(kv[1])
		switch key {
		case "namespaces":
			for _, ns := range strings.Split(val, ",") {
				ns = strings.TrimSpace(ns)
				if ns != "" {
					signer.Namespaces = append(signer.Namespaces, ns)
				}
			}
		case "valid-after":
			t, err := parseAllowedSignerTime(val)
			if err != nil {
				return fmt.Errorf("invalid valid-after %q: %w", val, err)
			}
			signer.ValidAfter = &t
		case "valid-before":
			t, err := parseAllowedSignerTime(val)
			if err != nil {
				return fmt.Errorf("invalid valid-before %q: %w", val, err)
			}
			signer.ValidBefore = &t
		default:
			return fmt.Errorf("unsupported option %q", key)
		}
	}
	return nil
}

func parseAllowedSignerTime(v string) (time.Time, error) {
	// OpenSSH accepts YYYYMMDD[HHMM[SS]] or YYYY-MM-DD[THH:MM:SS]
	layouts := []string{
		"20060102150405",
		"200601021504",
		"20060102",
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.ParseInLocation(layout, v, time.UTC); err == nil {
			return t, nil
		}
	}
	if _, err := strconv.ParseInt(v, 10, 64); err == nil {
		return time.Time{}, fmt.Errorf("unrecognized timestamp format %q", v)
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp %q", v)
}

// VerifySSHSig verifies an OpenSSH SSHSIG signature PEM against expectedNamespace and allowed signers.
func VerifySSHSig(message, sigPEM []byte, expectedNamespace string, signers []AllowedSigner, now time.Time) (*AllowedSigner, error) {
	if expectedNamespace == "" {
		return nil, errors.New("expected namespace must not be empty")
	}
	if len(signers) == 0 {
		return nil, errors.New("no allowed signers configured")
	}

	block, _ := pem.Decode(sigPEM)
	if block == nil || block.Type != "SSH SIGNATURE" {
		return nil, errors.New("invalid SSH SIGNATURE PEM block")
	}

	r := bytes.NewReader(block.Bytes)
	magic := make([]byte, len(sshSigMagic))
	if _, err := r.Read(magic); err != nil || string(magic) != sshSigMagic {
		return nil, errors.New("invalid SSHSIG magic preamble")
	}
	var sigVersion uint32
	if err := binary.Read(r, binary.BigEndian, &sigVersion); err != nil {
		return nil, fmt.Errorf("read sig version: %w", err)
	}
	if sigVersion != 1 {
		return nil, fmt.Errorf("unsupported SSHSIG version %d", sigVersion)
	}

	pubKeyBytes, err := readSSHString(r)
	if err != nil {
		return nil, fmt.Errorf("read publickey: %w", err)
	}
	namespaceBytes, err := readSSHString(r)
	if err != nil {
		return nil, fmt.Errorf("read namespace: %w", err)
	}
	reservedBytes, err := readSSHString(r)
	if err != nil {
		return nil, fmt.Errorf("read reserved: %w", err)
	}
	hashAlgBytes, err := readSSHString(r)
	if err != nil {
		return nil, fmt.Errorf("read hash_algorithm: %w", err)
	}
	sigBlobBytes, err := readSSHString(r)
	if err != nil {
		return nil, fmt.Errorf("read signature: %w", err)
	}
	if r.Len() != 0 {
		return nil, errors.New("trailing bytes in SSHSIG payload")
	}

	namespace := string(namespaceBytes)
	if namespace != expectedNamespace {
		return nil, fmt.Errorf("namespace mismatch: got %q, want %q", namespace, expectedNamespace)
	}

	pubKey, err := ssh.ParsePublicKey(pubKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("parse embedded public key: %w", err)
	}

	var sig ssh.Signature
	if err := ssh.Unmarshal(sigBlobBytes, &sig); err != nil {
		return nil, fmt.Errorf("unmarshal ssh signature: %w", err)
	}

	hashAlg := string(hashAlgBytes)
	var digest []byte
	switch hashAlg {
	case "sha256":
		sum := sha256.Sum256(message)
		digest = sum[:]
	case "sha512":
		sum := sha512.Sum512(message)
		digest = sum[:]
	default:
		return nil, fmt.Errorf("unsupported hash algorithm %q", hashAlg)
	}

	// Construct signed payload per PROTOCOL.sshsig:
	// "SSHSIG" || string(namespace) || string(reserved) || string(hash_algorithm) || string(H(message))
	var signedBuf bytes.Buffer
	signedBuf.WriteString(sshSigMagic)
	writeSSHString(&signedBuf, namespaceBytes)
	writeSSHString(&signedBuf, reservedBytes)
	writeSSHString(&signedBuf, hashAlgBytes)
	writeSSHString(&signedBuf, digest)

	if err := pubKey.Verify(signedBuf.Bytes(), &sig); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}

	// Check that the verified key is authorized in allowed_signers for this namespace & time.
	keyWire := pubKey.Marshal()
	for i := range signers {
		s := &signers[i]
		if !bytes.Equal(s.PublicKey.Marshal(), keyWire) {
			continue
		}
		if !namespaceAllowed(s.Namespaces, namespace) {
			continue
		}
		if s.ValidAfter != nil && now.Before(*s.ValidAfter) {
			continue
		}
		if s.ValidBefore != nil && now.After(*s.ValidBefore) {
			continue
		}
		return s, nil
	}

	return nil, fmt.Errorf("signer key %s not authorized for namespace %q at %s",
		ssh.FingerprintSHA256(pubKey), namespace, now.UTC().Format(time.RFC3339))
}

func namespaceAllowed(allowed []string, ns string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, pat := range allowed {
		if pat == ns {
			return true
		}
		if strings.HasSuffix(pat, "*") && strings.HasPrefix(ns, strings.TrimSuffix(pat, "*")) {
			return true
		}
	}
	return false
}

func readSSHString(r *bytes.Reader) ([]byte, error) {
	var length uint32
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if int(length) > r.Len() {
		return nil, errors.New("ssh string exceeds remaining buffer")
	}
	buf := make([]byte, length)
	if _, err := r.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeSSHString(w *bytes.Buffer, data []byte) {
	_ = binary.Write(w, binary.BigEndian, uint32(len(data)))
	w.Write(data)
}
