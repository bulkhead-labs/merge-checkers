package secrets

import "errors"

// Service names one role with its own encrypted secrets file.
type Service string

const (
	Signer     Service = "signer"
	Worker     Service = "worker"
	App        Service = "app"
	Mirror     Service = "mirror"
	MirrorRead Service = "mirror-read"
)

// AppPrivateKey is the key name holding the GitHub App private key in the
// signer's secrets file.
const AppPrivateKey = "github_app_private_key"

// GitHubWebhookSecret is the key name holding the GitHub webhook HMAC secret
// in the app's secrets file.
const GitHubWebhookSecret = "github_webhook_secret"

// WorkerModelAPIKey is the key name holding a model endpoint API key in the
// worker's secrets file. Policies reference key names, never values.
const WorkerModelAPIKey = "model_api_key"

// WorkerModelAPIKeyHosts is the sealed comma-separated exact host[:port]
// allowlist beside WorkerModelAPIKey. A worker key is released only to a
// listed host; policy key names ending in _hosts are reserved.
const WorkerModelAPIKeyHosts = WorkerModelAPIKey + "_hosts"

// S3 static SigV4 credential key names in the mirror service's secrets file.
// mirror.sops.yaml holds the prefix-scoped read+write identity; the separate
// mirror-read.sops.yaml read-only identity is host-side only (mc audit verify
// --mirror and mc doctor --host) and is never read by the mirror command.
const (
	MirrorS3AccessKeyID     = "s3_access_key_id"
	MirrorS3SecretAccessKey = "s3_secret_access_key"
	MirrorS3SessionToken    = "s3_session_token"

	// MirrorReadS3AccessKeyID aliases the same flat key names in the separate
	// mirror-read.sops.yaml file.
	MirrorReadS3AccessKeyID     = MirrorS3AccessKeyID
	MirrorReadS3SecretAccessKey = MirrorS3SecretAccessKey
	MirrorReadS3SessionToken    = MirrorS3SessionToken
)

// Optional alert webhook keys in the app's secrets file. Both present enables
// mirror watcher webhook delivery; both absent keeps log-only mode; partial or
// invalid values are logged and disable delivery without failing serve. M6
// will replace this interim file configuration with DB/UI endpoints.
const (
	AlertWebhookURL    = "alert_webhook_url"
	AlertWebhookSecret = "alert_webhook_secret"
)

// GitHubOAuthClientID and GitHubOAuthClientSecret are the key names holding
// the App's OAuth client id and secret in the app's secrets file. The secret
// seals the short-lived __Host-mc_oauth cookie and is never in env, argv,
// stack.json or logs.
const (
	GitHubOAuthClientID     = "github_oauth_client_id"
	GitHubOAuthClientSecret = "github_oauth_client_secret"
)

// Sentinel errors returned by the secrets packages.
var (
	ErrNotFound   = errors.New("secrets: file not found")
	ErrExists     = errors.New("secrets: file already exists")
	ErrIdentity   = errors.New("secrets: invalid identity")
	ErrFormat     = errors.New("secrets: invalid file format")
	ErrDecrypt    = errors.New("secrets: decryption failed")
	ErrMissingKey = errors.New("secrets: missing key")
)

// Valid reports whether s is one of the known services.
func (s Service) Valid() bool {
	switch s {
	case Signer, Worker, App, Mirror, MirrorRead:
		return true
	default:
		return false
	}
}

// FileName is the SOPS file name for the service.
func (s Service) FileName() string {
	return string(s) + ".sops.yaml"
}
