package cert

import "os"

// ChallengeMountParams defines the orthogonal parameters for cert.challenge.mount.
type ChallengeMountParams struct {
	Domain               string      `json:"domain" source:"remote" role:"lookup_key" required:"true"`
	FileName             string      `json:"file_name" source:"remote" required:"true"`
	TokenBody            string      `json:"token_body" source:"remote" required:"true"`
	Domains              []string    `json:"domains" source:"local" required:"true"`
	ChallengeDir         string      `json:"challenge_dir" source:"local" required:"true"`
	FileMode             os.FileMode `json:"file_mode" source:"local"`
	ChallengeOwner       string      `json:"challenge_owner" source:"local"`
}

// CertDeployParams defines the orthogonal parameters for cert.deploy.
type CertDeployParams struct {
	Domain        string   `json:"domain" source:"remote" role:"lookup_key" required:"true"`
	FullchainPEM  string   `json:"fullchain_pem" source:"remote" required:"true"`
	PrivateKeyPEM string   `json:"private_key_pem" source:"remote" required:"true"`
	Domains       []string `json:"domains" source:"local" required:"true"`
	CertDir       string   `json:"cert_dir" source:"local" required:"true"`
	CertOwner     string   `json:"cert_owner" source:"local"`
}

// CertRollbackParams defines the orthogonal parameters for cert.rollback.
type CertRollbackParams struct {
	Domain        string   `json:"domain" source:"remote" role:"lookup_key" required:"true"`
	TargetVersion int      `json:"target_version,omitempty" source:"remote"`
	Domains       []string `json:"domains" source:"local" required:"true"`
	CertDir       string   `json:"cert_dir" source:"local" required:"true"`
}

// ChallengeCleanupParams defines the orthogonal parameters for cert.challenge.cleanup.
type ChallengeCleanupParams struct {
	Domain               string   `json:"domain" source:"remote" role:"lookup_key" required:"true"`
	FileName             string   `json:"file_name" source:"remote" required:"true"`
	Domains              []string `json:"domains" source:"local" required:"true"`
	ChallengeDir         string   `json:"challenge_dir" source:"local" required:"true"`
}
