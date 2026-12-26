package repotest

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestS_115_MirrorDeployRunbookAndE2E(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range []string{
		filepath.Join("deploy", "compose", "compose.mirror.yaml"),
		filepath.Join("deploy", "mirror", "policies", "mirror-policy.json"),
		filepath.Join("deploy", "mirror", "policies", "mirror-read-policy.json"),
		filepath.Join("deploy", "mirror", "policies", "bucket-policy.json"),
		filepath.Join("docs", "runbooks", "event-log-mirror.md"),
		filepath.Join("scripts", "mirror-e2e.sh"),
		filepath.Join("e2e", "mirror", "doc.go"),
		filepath.Join("e2e", "mirror", "e2e_test.go"),
		filepath.Join("e2e", "mirror", "setup_test.go"),
		filepath.Join("e2e", "mirror", "admin_test.go"),
		filepath.Join("e2e", "mirror", "stack_test.go"),
		filepath.Join("e2e", "mirror", "artifacts_test.go"),
		filepath.Join(".github", "workflows", "mirror-e2e.yml"),
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}

	// ---- Compose overlay: optional profiles, pinned images, isolation ----
	composeText := readRepoFile(t, filepath.Join("deploy", "compose", "compose.mirror.yaml"))
	var composeDoc any
	if err := yaml.Unmarshal([]byte(composeText), &composeDoc); err != nil {
		t.Fatalf("parse compose.mirror.yaml: %v", err)
	}
	compose := stringMap(t, composeDoc, "compose")
	services := stringMap(t, compose["services"], "compose.services")
	for _, svc := range []string{"object-store", "clickhouse", "mirror"} {
		if _, ok := services[svc]; !ok {
			t.Errorf("compose.mirror.yaml missing service %s", svc)
		}
	}
	objSvc := stringMap(t, services["object-store"], "services.object-store")
	chSvc := stringMap(t, services["clickhouse"], "services.clickhouse")
	prodSvc := stringMap(t, services["mirror"], "services.mirror")
	if got := stringList(t, objSvc["profiles"], "object-store.profiles"); len(got) != 1 || got[0] != "mirror-e2e" {
		t.Errorf("object-store profiles = %v, want [mirror-e2e]", got)
	}
	if got := stringList(t, chSvc["profiles"], "clickhouse.profiles"); len(got) != 1 || got[0] != "mirror-e2e" {
		t.Errorf("clickhouse profiles = %v, want [mirror-e2e]", got)
	}
	if got := stringList(t, prodSvc["profiles"], "mirror.profiles"); len(got) != 1 || got[0] != "mirror" {
		t.Errorf("mirror profiles = %v, want [mirror]", got)
	}

	pins := map[string]string{
		"object-store": "pgsty/silo:RELEASE.2026-12-16T00-00-00Z@sha256:e4c99e238f95c277084ff4ea3d1767cda5cd53739d1405d86f5bb6cfa5022d8f",
		"clickhouse":   "clickhouse/clickhouse-server:25.8.33.6@sha256:0152dd511befe6a2c2ef53e930726179669b08116da78500b37c51c96ff5ee77",
	}
	for svc, want := range pins {
		sv := stringMap(t, services[svc], "services."+svc)
		if sv["image"] != want {
			t.Errorf("%s image = %v, want pinned tag+digest %s", svc, sv["image"], want)
		}
	}
	if img, _ := prodSvc["image"].(string); !strings.Contains(img, "${MC_IMAGE:?") || !strings.Contains(img, "sha256") {
		t.Errorf("mirror production image must require a pinned MC_IMAGE@sha256:..., got %v", prodSvc["image"])
	}
	if strings.Contains(composeText, ":latest") {
		t.Error("compose.mirror.yaml uses :latest")
	}
	// Every literal image reference has both a tag and an @sha256 digest.
	imageRe := regexp.MustCompile(`(?m)^\s*image:\s*([^\s#]+)`)
	for _, m := range imageRe.FindAllStringSubmatch(composeText, -1) {
		ref := m[1]
		if strings.Contains(ref, "${") {
			continue
		}
		if !strings.Contains(ref, "@sha256:") || strings.HasSuffix(strings.SplitN(ref, "@", 2)[0], ":latest") || !strings.Contains(strings.SplitN(ref, "@", 2)[0], ":") {
			t.Errorf("compose image %q is not pinned by tag + sha256 digest", ref)
		}
	}

	// No published ports anywhere in the overlay; internal-only networks.
	if strings.Contains(stripYAMLComments(composeText), "ports:") {
		t.Error("compose.mirror.yaml publishes ports; mirror profiles must publish none")
	}
	networks := stringMap(t, compose["networks"], "compose.networks")
	for _, netName := range []string{"mirror-e2e-internal", "mirror-internal"} {
		net := stringMap(t, networks[netName], "compose.networks."+netName)
		if internal, _ := net["internal"].(bool); !internal {
			t.Errorf("network %s is not internal: true", netName)
		}
	}
	if egress := stringMap(t, networks["mirror-egress"], "networks.mirror-egress"); egress["external"] != true {
		t.Error("mirror-egress network must be the operator's external egress-proxy network")
	}
	// object-store internal-only and no console port; ClickHouse internal-only.
	if _, ok := objSvc["ports"]; ok {
		t.Error("object-store must not publish ports")
	}
	if _, ok := chSvc["ports"]; ok {
		t.Error("clickhouse must not publish ports")
	}
	objNets := stringMap(t, objSvc["networks"], "object-store.networks")
	if len(objNets) != 1 {
		t.Errorf("object-store networks = %v, want only mirror-e2e-internal", objNets)
	}
	if _, ok := objNets["mirror-e2e-internal"]; !ok {
		t.Error("object-store missing mirror-e2e-internal alias map")
	}
	switch nets := chSvc["networks"].(type) {
	case []any:
		if len(nets) != 1 || nets[0] != "mirror-e2e-internal" {
			t.Errorf("clickhouse networks = %v, want only mirror-e2e-internal", nets)
		}
	case map[string]any:
		if len(nets) != 1 {
			t.Errorf("clickhouse networks = %v, want only mirror-e2e-internal", nets)
		}
	default:
		t.Errorf("clickhouse networks = %T, want mirror-e2e-internal", chSvc["networks"])
	}
	// Resources and hardening.
	for _, svc := range []string{"object-store", "clickhouse", "mirror"} {
		sv := stringMap(t, services[svc], "services."+svc)
		if sv["security_opt"] == nil {
			t.Errorf("%s missing security_opt no-new-privileges", svc)
		}
		if sv["mem_limit"] == nil {
			t.Errorf("%s missing memory limit", svc)
		}
		if sv["cap_drop"] == nil {
			t.Errorf("%s missing cap_drop", svc)
		}
	}
	if prodSvc["read_only"] != true || prodSvc["user"] == nil {
		t.Error("production mirror service must be non-root and read-only rootfs")
	}
	if _, ok := prodSvc["ports"]; ok {
		t.Error("production mirror service must publish no ports")
	}
	// Non-secret env only; only mirror.sops.yaml + age identity + CA mounted.
	prodEnv := stringMap(t, prodSvc["environment"], "mirror.environment")
	for _, required := range []string{"MC_DATABASE_URL", "MC_MIRROR_S3_ENDPOINT", "MC_MIRROR_S3_REGION", "MC_MIRROR_S3_BUCKET", "MC_MIRROR_S3_PREFIX", "MC_MIRROR_S3_PATH_STYLE", "MC_MIRROR_POLL_INTERVAL", "MC_SECRETS_DIR", "MC_AGE_IDENTITY_FILE", "SSL_CERT_FILE"} {
		if _, ok := prodEnv[required]; !ok {
			t.Errorf("mirror production env missing %s", required)
		}
	}
	for name := range prodEnv {
		lower := strings.ToLower(name)
		if name == "MC_SECRETS_DIR" {
			continue // non-secret path setting, never a secret value
		}
		if strings.Contains(lower, "secret") || strings.Contains(lower, "password") || strings.Contains(lower, "access_key") || strings.Contains(lower, "token") || strings.Contains(lower, "age_key") || strings.Contains(lower, "private_key") {
			t.Errorf("mirror production env has secret-looking variable %s", name)
		}
	}
	prodVols, ok := prodSvc["volumes"].([]any)
	if !ok || len(prodVols) == 0 {
		t.Fatalf("mirror volumes = %T", prodSvc["volumes"])
	}
	joinedVols := ""
	for _, v := range prodVols {
		switch typed := v.(type) {
		case string:
			joinedVols += typed + "\n"
		case map[string]any:
			joinedVols += stringMapField(typed, "source") + ":" + stringMapField(typed, "target") + "\n"
		}
	}
	if !strings.Contains(joinedVols, "mirror.sops.yaml") {
		t.Error("production mirror must mount mirror.sops.yaml")
	}
	if strings.Contains(stripYAMLComments(joinedVols), "mirror-read") {
		t.Error("production mirror must never mount mirror-read.sops.yaml")
	}
	if !strings.Contains(joinedVols, "mirror.agekey") {
		t.Error("production mirror must mount the age identity")
	}
	// The overlay is never referenced by ci.yml, make check/e2e, mc dev or defaults.
	if strings.Contains(readRepoFile(t, ".github/workflows/ci.yml"), "compose.mirror") || strings.Contains(readRepoFile(t, ".github/workflows/ci.yml"), "e2e-mirror") {
		t.Error("ci.yml must stay Docker-free and unchanged")
	}
	for _, rel := range []string{filepath.Join("cmd", "mc", "dev.go"), filepath.Join("internal", "devstack", "stack.go")} {
		if data, err := os.ReadFile(filepath.Join(root, rel)); err == nil && (strings.Contains(string(data), "compose.mirror") || strings.Contains(string(data), "e2e-mirror")) {
			t.Errorf("%s references mirror compose/e2e; mc dev must stay unchanged", rel)
		}
	}

	// ---- Policies: templates, allowed/denied actions ----
	type statement struct {
		Sid       string         `json:"Sid"`
		Effect    string         `json:"Effect"`
		Action    any            `json:"Action"`
		Resource  any            `json:"Resource"`
		Condition map[string]any `json:"Condition"`
	}
	type policyDoc struct {
		Version   string      `json:"Version"`
		Statement []statement `json:"Statement"`
	}
	parsePolicy := func(rel string) (string, policyDoc) {
		text := readRepoFile(t, rel)
		if !strings.Contains(text, "<bucket>") || !strings.Contains(text, "<prefix>") {
			t.Errorf("%s missing <bucket>/<prefix> placeholders", rel)
		}
		var doc policyDoc
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		if doc.Version != "2012-10-17" || len(doc.Statement) == 0 {
			t.Errorf("%s invalid policy version/statements", rel)
		}
		return text, doc
	}
	actions := func(v any) []string {
		switch typed := v.(type) {
		case string:
			return []string{typed}
		case []any:
			out := make([]string, 0, len(typed))
			for _, item := range typed {
				if s, ok := item.(string); ok {
					out = append(out, s)
				}
			}
			return out
		}
		return nil
	}
	policyActions := func(doc policyDoc) (allow, deny map[string]bool) {
		allow, deny = map[string]bool{}, map[string]bool{}
		for _, st := range doc.Statement {
			for _, act := range actions(st.Action) {
				if st.Effect == "Allow" {
					allow[act] = true
				}
				if st.Effect == "Deny" {
					deny[act] = true
				}
			}
		}
		return allow, deny
	}
	mirrorText, mirrorDoc := parsePolicy(filepath.Join("deploy", "mirror", "policies", "mirror-policy.json"))
	mAllow, mDeny := policyActions(mirrorDoc)
	for _, want := range []string{"s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts", "s3:ListBucket"} {
		if !mAllow[want] {
			t.Errorf("mirror policy missing Allow %s", want)
		}
	}
	if !strings.Contains(mirrorText, `"s3:prefix"`) || !strings.Contains(mirrorText, "StringLike") {
		t.Error("mirror policy ListBucket must scope s3:prefix with a condition")
	}
	for _, refused := range []string{"s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectRetention", "s3:PutObjectLegalHold", "s3:BypassGovernanceRetention", "s3:PutBucketVersioning", "s3:PutBucketObjectLockConfiguration"} {
		if mAllow[refused] {
			t.Errorf("mirror policy must not allow %s", refused)
		}
		if !mDeny[refused] {
			t.Errorf("mirror policy should explicitly deny %s", refused)
		}
	}
	for _, st := range mirrorDoc.Statement {
		if st.Effect != "Allow" {
			continue
		}
		for _, act := range actions(st.Action) {
			if act == "s3:GetObject" || act == "s3:PutObject" {
				res, _ := st.Resource.([]any)
				for _, r := range res {
					if rs, _ := r.(string); strings.Contains(rs, ":::<bucket>/*") {
						t.Errorf("mirror %s must be prefix-scoped, not bucket-wide", act)
					}
				}
			}
		}
	}
	_, readDoc := parsePolicy(filepath.Join("deploy", "mirror", "policies", "mirror-read-policy.json"))
	rAllow, rDeny := policyActions(readDoc)
	for _, want := range []string{"s3:GetObject", "s3:ListBucket", "s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration"} {
		if !rAllow[want] {
			t.Errorf("mirror-read policy missing Allow %s", want)
		}
	}
	for _, refused := range []string{"s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectRetention", "s3:PutObjectLegalHold", "s3:BypassGovernanceRetention"} {
		if rAllow[refused] {
			t.Errorf("mirror-read policy must not allow %s", refused)
		}
		if !rDeny[refused] {
			t.Errorf("mirror-read policy should explicitly deny %s", refused)
		}
	}
	bucketPolicy := readRepoFile(t, filepath.Join("deploy", "mirror", "policies", "bucket-policy.json"))
	if !strings.Contains(bucketPolicy, `<bucket>`) {
		t.Error("bucket-policy.json missing <bucket> placeholder")
	}
	var bucketDoc policyDoc
	if err := json.Unmarshal([]byte(bucketPolicy), &bucketDoc); err != nil {
		t.Fatalf("parse bucket-policy.json: %v", err)
	}
	if bucketDoc.Version != "2012-10-17" || len(bucketDoc.Statement) == 0 {
		t.Error("bucket-policy.json invalid version/statements")
	}
	secureDeny := false
	for _, st := range bucketDoc.Statement {
		if st.Effect != "Deny" {
			t.Errorf("bucket-policy.json statement %q must be explicit Deny", st.Sid)
		}
		rawStmt, _ := json.Marshal(st)
		if strings.Contains(string(rawStmt), "REST-QUERY-STRING") || strings.Contains(string(rawStmt), "s3:authType") {
			t.Errorf("bucket-policy.json statement %q must not misuse s3:authType (presigned query-string is authenticated, not anonymous)", st.Sid)
		}
		if st.Sid == "DenyInsecureTransport" {
			cond, _ := json.Marshal(st.Condition)
			if !strings.Contains(string(cond), "aws:SecureTransport") || !strings.Contains(string(cond), `"false"`) {
				t.Errorf("bucket-policy.json DenyInsecureTransport condition = %s, want aws:SecureTransport=false", cond)
			}
			var resources []string
			switch typed := st.Resource.(type) {
			case string:
				resources = []string{typed}
			case []any:
				for _, item := range typed {
					if rs, ok := item.(string); ok {
						resources = append(resources, rs)
					}
				}
			}
			hasBucket, hasObjects := false, false
			for _, rs := range resources {
				if rs == "arn:aws:s3:::<bucket>" {
					hasBucket = true
				}
				if rs == "arn:aws:s3:::<bucket>/*" {
					hasObjects = true
				}
			}
			if !hasBucket || !hasObjects {
				t.Errorf("bucket-policy.json DenyInsecureTransport resources = %v, want bucket and objects", resources)
			}
			secureDeny = true
		}
	}
	if !secureDeny {
		t.Error("bucket-policy.json missing DenyInsecureTransport statement")
	}
	if !strings.Contains(bucketPolicy, "aws:SecureTransport") {
		t.Error("bucket-policy.json must deny non-TLS via aws:SecureTransport")
	}

	// ---- Runbook content ----
	runbook := readRepoFile(t, filepath.Join("docs", "runbooks", "event-log-mirror.md"))
	for _, want := range []string{
		"pgsty/silo:RELEASE.2026-12-16T00-00-00Z@sha256:e4c99e238f95c277084ff4ea3d1767cda5cd53739d1405d86f5bb6cfa5022d8f",
		"pgsty/mc:RELEASE.2026-12-16T00-00-00Z@sha256:6dbd022bd3c11bad8242646240b8fcd28f6facc1121b3616f6d0a49771f05080",
		"clickhouse/clickhouse-server:25.8.33.6@sha256:0152dd511befe6a2c2ef53e930726179669b08116da78500b37c51c96ff5ee77",
		"AGPL-3.0-or-later",
		"Apache-2.0",
		"not affiliated with, endorsed by, or sponsored by MinIO",
		"SBOM",
		"docker manifest inspect",
		"mb --with-lock",
		"retention set --default compliance 365d",
		"Compliance",
		"365 days",
		"GetBucketVersioning",
		"GetBucketObjectLockConfiguration",
		"aws:SecureTransport",
		"deploy/mirror/policies/mirror-policy.json",
		"deploy/mirror/policies/mirror-read-policy.json",
		"s3:GetObject",
		"s3:PutObject",
		"s3:AbortMultipartUpload",
		"s3:ListMultipartUploadParts",
		"s3:ListBucket",
		"s3:DeleteObject",
		"s3:DeleteObjectVersion",
		"s3:PutObjectRetention",
		"s3:PutObjectLegalHold",
		"s3:BypassGovernanceRetention",
		"s3:GetBucketVersioning",
		"s3:GetBucketObjectLockConfiguration",
		"StringLike",
		"secrets/mirror.sops.yaml",
		"secrets/mirror-read.sops.yaml",
		"s3_access_key_id",
		"s3_secret_access_key",
		"s3_session_token",
		"age-keygen",
		"0600",
		"SOPS_AGE_KEY",
		"MC_DATABASE_URL",
		"MC_MIRROR_S3_ENDPOINT",
		"MC_MIRROR_S3_REGION",
		"MC_MIRROR_S3_BUCKET",
		"MC_MIRROR_S3_PREFIX",
		"MC_MIRROR_S3_PATH_STYLE",
		"MC_MIRROR_POLL_INTERVAL",
		"MC_MIRROR_SEGMENT_MAX_EVENTS",
		"MC_MIRROR_SEGMENT_MAX_BYTES",
		"MC_MIRROR_SEGMENT_MAX_OPEN",
		"MC_MIRROR_ROW_GROUP_MAX_ROWS",
		"MC_MIRROR_ROW_GROUP_MAX_BYTES",
		"MC_MIRROR_PART_BYTES",
		"MC_MIRROR_ALERT_FAILURES",
		"MC_MIRROR_ALERT_LAG",
		"MC_SECRETS_DIR",
		"MC_AGE_IDENTITY_FILE",
		"SSL_CERT_FILE",
		"169.254.0.0/16",
		"RFC1918",
		"443",
		"egress proxy",
		"pending",
		"use_hive_partitioning",
		"ClickHouse",
		"DuckDB",
		"BigQuery",
		"Athena",
		"Rotation",
		"Restore",
		"mc-heavy make e2e-mirror",
		".mc/e2e-artifacts/mirror-",
		"Troubleshooting",
		"never",
		"plaintext",
		"env",
		"argv",
		"stdin",
		"mcli()",
		"/cfg",
		"/policies",
		"bucket-policy.rendered.json",
		"Enter Secret Key",
		"no-echo",
		"mode-0600 ClickHouse",
		"keys/mirror.agekey",
		"keys/mirror-read.agekey",
		"certs/private.key",
		"MC_MIRROR_S3_PREFIX",
	} {
		if !strings.Contains(runbook, want) {
			t.Errorf("docs/runbooks/event-log-mirror.md missing %q", want)
		}
	}
	for _, banned := range []string{"verificationMode>none", "InsecureSkipVerify", "SOPS_AGE_KEY=", "AGE-SECRET-KEY-", "-----BEGIN", `/root/.mc`, `--config-dir "$ADMIN_CFG"`} {
		if strings.Contains(runbook, banned) {
			t.Errorf("docs/runbooks/event-log-mirror.md contains forbidden %q", banned)
		}
	}
	if regexp.MustCompile(`admin user add silo\s+<[^>]+>\s+<[^>]+>`).MatchString(runbook) {
		t.Error("docs/runbooks/event-log-mirror.md puts admin user secrets in positional argv")
	}

	// ---- Makefile / script / e2e tag isolation ----
	makefile := readRepoFile(t, "Makefile")
	for _, line := range strings.Split(makefile, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "check:") && strings.Contains(trimmed, "e2e-mirror") {
			t.Error("make check must not depend on e2e-mirror")
		}
		if strings.HasPrefix(trimmed, "e2e:") && strings.Contains(trimmed, "e2e-mirror") {
			t.Error("make e2e must not depend on e2e-mirror")
		}
		if strings.HasPrefix(trimmed, "check:") && strings.Contains(strings.ToLower(trimmed), "docker") {
			t.Error("make check must stay Docker-free")
		}
		if strings.HasPrefix(trimmed, "test:") && strings.Contains(strings.ToLower(trimmed), "docker") {
			t.Error("make test must stay Docker-free")
		}
	}
	if !strings.Contains(makefile, "\ne2e-mirror:\n") {
		t.Error("Makefile missing e2e-mirror target")
	}
	if !strings.Contains(makefile, "scripts/mirror-e2e.sh") {
		t.Error("Makefile e2e-mirror target must invoke scripts/mirror-e2e.sh")
	}
	if !strings.Contains(makefile, "go vet -tags mirrore2e ./e2e/mirror/...") {
		t.Error("Makefile vet missing mirrore2e tag vet")
	}
	if !strings.Contains(makefile, "go vet -tags e2e ./e2e/...") {
		t.Error("Makefile vet lost the e2e tag vet")
	}
	script := readRepoFile(t, filepath.Join("scripts", "mirror-e2e.sh"))
	for _, want := range []string{"set -euo pipefail", "docker compose version", "openssl", "free -m", "2048", "TMPDIR=/var/tmp", "mc-heavy make e2e-mirror", "go test -tags mirrore2e", "-count=1", "-timeout 30m", "./e2e/mirror/...", "down --volumes --remove-orphans", "trap", "mktemp -d /var/tmp/mc-mirror-e2e", "rm -rf", "MC_MIRROR_E2E_RUN_ID", "cleanup()", "cleanup.env", "MC_MIRROR_E2E_ADMIN_ENV_FILE=$cleanup_env", ".mc/mirror-e2e/$RUN_ID", "kill_process_group", "stop_devstack", "set -m", "volume ls -q", "network ls -q", "label=com.docker.compose.project"} {
		if !strings.Contains(script, want) {
			t.Errorf("scripts/mirror-e2e.sh missing %q", want)
		}
	}
	if regexp.MustCompile(`mktemp[^\n]*\s/tmp/`).MatchString(script) || strings.Contains(script, "tee /tmp") || strings.Contains(script, "SOPS_AGE_KEY") {
		t.Error("scripts/mirror-e2e.sh uses /tmp or SOPS_AGE_KEY")
	}
	if regexp.MustCompile(`MC_MIRROR_E2E_ADMIN_ENV_FILE=[^\n]*compose\.mirror\.yaml`).MatchString(script) || strings.Contains(script, ".mc/mirror-e2e/run\"") {
		t.Error("scripts/mirror-e2e.sh cleanup trap uses a compose YAML as env file or a non-per-run run dir")
	}
	setupSrc := readRepoFile(t, filepath.Join("e2e", "mirror", "setup_test.go"))
	if !strings.Contains(setupSrc, `"docker", "pull", ref`) {
		t.Error("e2e/mirror/setup_test.go must pull missing pinned images (including mcli) by exact tag@digest")
	}
	artifactsSrc := readRepoFile(t, filepath.Join("e2e", "mirror", "artifacts_test.go"))
	for _, want := range []string{"collectJSONStrings", "recordingReporter", "TestS_115_5EvidenceScanRejectsInjectedSecret"} {
		if !strings.Contains(artifactsSrc, want) {
			t.Errorf("e2e/mirror/artifacts_test.go missing %q", want)
		}
	}
	doc := readRepoFile(t, filepath.Join("e2e", "mirror", "doc.go"))
	if strings.Contains(doc, "//go:build") {
		t.Error("e2e/mirror/doc.go must remain untagged so go test ./... sees an empty package")
	}
	if !strings.Contains(doc, "package mirror") {
		t.Error("e2e/mirror/doc.go missing package mirror")
	}
	testSources := ""
	entries, err := os.ReadDir(filepath.Join(root, "e2e", "mirror"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, "e2e", "mirror", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if !strings.HasPrefix(text, "//go:build mirrore2e") {
			t.Errorf("e2e/mirror/%s missing //go:build mirrore2e", entry.Name())
		}
		if strings.Contains(text, "//go:build e2e") {
			t.Errorf("e2e/mirror/%s must not use the e2e tag", entry.Name())
		}
		testSources += text
	}
	for _, id := range []string{"S-115-1", "S-115-2", "S-115-3", "S-115-4", "S-115-5", "S-115-6"} {
		if !strings.Contains(testSources, id) {
			t.Errorf("e2e/mirror tests missing scenario id %s", id)
		}
	}
	for _, want := range []string{"putBucketPolicy", "doUnsigned", "duplicate_rows_deduped", "SYSTEM STOP MERGES", "composeDownOK", "label=com.docker.compose.project"} {
		if !strings.Contains(testSources, want) {
			t.Errorf("e2e/mirror tests missing %q", want)
		}
	}
	if strings.Contains(testSources, "s3fake") {
		t.Error("e2e/mirror tests must use the real pinned store, not s3fake")
	}
	for _, banned := range []string{"MC_MIRROR_SKIP", "skip_verify", "InsecureSkipVerify", "verificationMode>none", "SOPS_AGE_KEY="} {
		if strings.Contains(testSources, banned) {
			t.Errorf("e2e/mirror tests contain forbidden bypass/secret surface %q", banned)
		}
	}

	// Non-test code must not import the e2e/mirror package (and cmd/mc must
	// not link test helpers).
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".mc" || name == "bin" || name == "node_modules" || name == "testdata" || name == "web" || name == "evals" || name == "e2e" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			imp := strings.Trim(spec.Path.Value, `"`)
			if strings.Contains(imp, "e2e/mirror") {
				t.Errorf("%s imports e2e/mirror", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// ---- Optional workflow: workflow_dispatch only, zero-cost, allowlisted ----
	workflowText := readRepoFile(t, filepath.Join(".github", "workflows", "mirror-e2e.yml"))
	var wf any
	if err := yaml.Unmarshal([]byte(workflowText), &wf); err != nil {
		t.Fatalf("parse mirror-e2e.yml: %v", err)
	}
	wfMap := stringMap(t, wf, "mirror-e2e")
	onMap := stringMap(t, wfMap["on"], "mirror-e2e.on")
	if len(onMap) != 1 {
		t.Errorf("mirror-e2e workflow triggers = %v, want workflow_dispatch only", onMap)
	}
	if _, ok := onMap["workflow_dispatch"]; !ok {
		t.Error("mirror-e2e workflow missing workflow_dispatch trigger")
	}
	for _, forbidden := range []string{"pull_request", "push", "schedule"} {
		if _, ok := onMap[forbidden]; ok {
			t.Errorf("mirror-e2e workflow must not trigger on %s", forbidden)
		}
	}
	perms := stringMap(t, wfMap["permissions"], "mirror-e2e.permissions")
	if len(perms) != 1 || perms["contents"] != "read" {
		t.Errorf("mirror-e2e permissions = %v, want contents: read only", perms)
	}
	jobs := stringMap(t, wfMap["jobs"], "mirror-e2e.jobs")
	job := stringMap(t, jobs["mirror-e2e"], "mirror-e2e.jobs.mirror-e2e")
	if timeout, ok := job["timeout-minutes"].(int); !ok || timeout != 30 {
		t.Errorf("mirror-e2e job timeout-minutes = %v, want 30", job["timeout-minutes"])
	}
	steps, ok := job["steps"].([]any)
	if !ok || len(steps) == 0 {
		t.Fatal("mirror-e2e job missing steps")
	}
	pinnedUse := regexp.MustCompile(`^actions/[a-z-]+@[0-9a-f]{40}$`)
	uploadAllowlisted := false
	for i, raw := range steps {
		step := stringMap(t, raw, "step")
		if uses, ok := step["uses"].(string); ok {
			if !pinnedUse.MatchString(uses) {
				t.Errorf("mirror-e2e step %d action %q is not pinned to a 40-hex SHA", i, uses)
			}
			if strings.HasPrefix(uses, "actions/upload-artifact@") {
				with := stringMap(t, step["with"], "upload-artifact.with")
				path, _ := with["path"].(string)
				if path == ".mc/e2e-artifacts/mirror-*/evidence.json" {
					uploadAllowlisted = true
				}
				if strings.Contains(path, ".mc/mirror-e2e") || strings.Contains(path, "*.sops") || strings.HasSuffix(path, ".mc") {
					t.Errorf("mirror-e2e upload path %q is not allowlisted", path)
				}
			}
		}
		if run, ok := step["run"].(string); ok && strings.Contains(run, "make e2e-mirror") {
			// expected
		}
	}
	if !uploadAllowlisted {
		t.Error("mirror-e2e workflow must upload only .mc/e2e-artifacts/mirror-*/evidence.json")
	}
	if !strings.Contains(workflowText, "make e2e-mirror") || !strings.Contains(workflowText, "timeout-minutes: 30") {
		t.Error("mirror-e2e workflow must run make e2e-mirror with a 30-minute timeout")
	}

	// ---- Docs/status/changelog/open-items assertions ----
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"M4 mirror slice 5 deployment, runbook and full MinIO-compatible + ClickHouse e2e pipeline built (#115, closes #115)",
		"deploy/compose/compose.mirror.yaml",
		"deploy/mirror/policies/",
		"docs/runbooks/event-log-mirror.md",
		"e2e/mirror/",
		"mirrore2e",
		"scripts/mirror-e2e.sh",
		"make e2e-mirror",
		"mirror-e2e.yml",
		"workflow_dispatch-only",
		"pgsty/silo",
		"pgsty/mc",
		"clickhouse/clickhouse-server:25.8.33.6",
		"AGPL-3.0-or-later",
		"Apache-2.0",
		"all five M4 mirror slices are built",
		"Slice 5",
		"M4 is In progress",
		"Optional MinIO + ClickHouse e2e pipeline",
		"egress-proxy",
		"nightly schedule",
		"MinIO fork decision",
		"7962945986",
		"7963592398",
		"make e2e-mirror` passed locally",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	changeLog := sectionText(tech, "## Change log")
	techCurrent := strings.Replace(tech, changeLog, "", 1)
	for _, banned := range []string{
		"deploy remains planned in M4",
		"deployment/e2e remains planned",
		"#115 deployment/e2e remains planned",
		"verify is built and deploy remains planned",
		"slices 1..4",
		"M4 remains Planned",
	} {
		if strings.Contains(techCurrent, banned) {
			t.Errorf("docs/technical-design.md current sections still contain stale %q", banned)
		}
	}
	if !strings.Contains(changeLog, "#115 accepted plan") || !strings.Contains(changeLog, "blocking check none") || !strings.Contains(changeLog, "fresh security review pass pending") {
		t.Error("docs/technical-design.md change log missing #115 row details")
	}
	openItems := sectionText(tech, "## Open items")
	for _, want := range []string{"MinIO + ClickHouse", "All five M4", "workflow_dispatch-only", "egress-proxy", "MinIO fork decision"} {
		if !strings.Contains(openItems, want) {
			t.Errorf("docs/technical-design.md open items missing %q", want)
		}
	}
	spec := readRepoFile(t, filepath.Join("docs", "spec", "event-log-mirror.md"))
	for _, want := range []string{
		"pgsty/silo:RELEASE.2026-12-16T00-00-00Z",
		"pgsty/mc",
		"clickhouse/clickhouse-server:25.8.33.6",
		"docs/runbooks/event-log-mirror.md",
		"deploy/compose/compose.mirror.yaml",
		"deploy/mirror/policies/",
		"make e2e-mirror",
		"use_hive_partitioning = 0",
		"Required full pipeline",
		"workflow_dispatch-only",
	} {
		if !strings.Contains(spec, want) {
			t.Errorf("docs/spec/event-log-mirror.md missing %q", want)
		}
	}
	for _, banned := range []string{"internal/s3", "#111", "#113", "planned `make e2e-mirror` target", "Planned deployment shape"} {
		if strings.Contains(spec, banned) {
			t.Errorf("docs/spec/event-log-mirror.md contains stale/implementation wording %q", banned)
		}
	}
	agents := readRepoFile(t, "AGENTS.md")
	agentsFlat := strings.Join(strings.Fields(agents), " ")
	for _, want := range []string{"make e2e-mirror", "pgsty/silo", "deploy/compose/compose.mirror.yaml", "docs/runbooks/event-log-mirror.md", "allowlisted, secret-scanned evidence", "never part of `make check`"} {
		if !strings.Contains(agents, want) && !strings.Contains(agentsFlat, want) {
			t.Errorf("AGENTS.md missing %q", want)
		}
	}
	readme := readRepoFile(t, "README.md")
	if !strings.Contains(readme, "docs/runbooks/event-log-mirror.md") || !strings.Contains(readme, "make e2e-mirror") {
		t.Error("README.md missing runbook pointer or make e2e-mirror mention")
	}

	// ---- No plaintext secrets in committed deploy/docs/script/workflow ----
	for _, rel := range []string{
		filepath.Join("deploy", "compose", "compose.mirror.yaml"),
		filepath.Join("deploy", "mirror", "policies", "mirror-policy.json"),
		filepath.Join("deploy", "mirror", "policies", "mirror-read-policy.json"),
		filepath.Join("deploy", "mirror", "policies", "bucket-policy.json"),
		filepath.Join("docs", "runbooks", "event-log-mirror.md"),
		filepath.Join("scripts", "mirror-e2e.sh"),
		filepath.Join(".github", "workflows", "mirror-e2e.yml"),
	} {
		text := readRepoFile(t, rel)
		for _, forbidden := range []string{"AGE-SECRET-KEY-", "-----BEGIN", "MINIO_ROOT_PASSWORD=", "MINIO_ROOT_USER=", "client_secret", "ghp_", "mct_"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s contains forbidden secret/plaintext marker %q", rel, forbidden)
			}
		}
	}
	// The compose file must not hardcode store admin credentials.
	if strings.Contains(composeText, "MINIO_ROOT_USER:") || strings.Contains(composeText, "MINIO_ROOT_PASSWORD:") {
		t.Error("compose.mirror.yaml hardcodes store root credentials")
	}
}

func stripYAMLComments(text string) string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = line[:idx]
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func stringMapField(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}
