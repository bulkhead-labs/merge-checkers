// Package alerts implements the narrow HMAC-SHA256 signed webhook sender used
// by the optional mirror watcher. It is an interim M4 slice (the approved
// alert format and optional app.sops.yaml keys) until M6 adds general alert
// endpoints/UI. It reads no environment, files or database; callers supply
// URL and secret bytes from the sealed app bundle and close the sender to
// clear the secret copy.
package alerts
