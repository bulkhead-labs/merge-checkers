package repotest

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
)

func TestS_72_EventLogMirrorDocs(t *testing.T) {
	spec := readRepoFile(t, filepath.Join("docs", "spec", "event-log-mirror.md"))
	for _, want := range []string{
		"mc-event-mirror-v1",
		"`body`",
		"`BINARY`",
		"zstd",
		"2,000 rows",
		"4 MiB",
		"mc_format",
		"mc_schema_version",
		"mc-event-mirror-manifest-v1",
		"mc-event-mirror-anchor-v1",
		"org_sha256",
		"date=",
		"write-once",
		"If-None-Match: *",
		"commit point",
		"UploadPart",
		"CompleteMultipartUpload",
		"AbortMultipartUpload",
		"mirror_state",
		"00019_event_mirror.sql",
		"Compliance",
		"365 days",
		"secrets/mirror.sops.yaml",
		"secrets/mirror-read.sops.yaml",
		"SOPS+age",
		"TLS 1.2+",
		"server-side encryption",
		"no client-side encryption",
		"mc audit verify --mirror",
		"mirror_behind",
		"mirror_ahead",
		"head_diverged",
		"mirror_gap",
		"mirror_truncated",
		"mirror_reordered",
		"mirror_missing_object",
		"mirror_bucket_prerequisite",
		"mirror_manifest_invalid",
		"mirror_anchor_invalid",
		"mirror_object_hash_mismatch",
		"mirror_chain_mismatch",
		"Exit codes",
		"residual risk",
		"MinIO",
		"ClickHouse",
		"CREATE TABLE mc_events",
		"s3(mc_mirror_read, format = 'Parquet')",
		"read_parquet",
		"LOAD DATA INTO",
		"CREATE EXTERNAL TABLE",
		"make check",
		"in-process",
		"loopback fake S3",
		"mc dev",
		// B1: prefix-scoped read+write mirror identity and amendment note.
		"prefix-scoped read+write",
		"required** `s3:ListBucket`",
		"`s3:GetObject` (covers",
		"s3:PutObjectRetention",
		"s3:PutObjectLegalHold",
		"s3:BypassGovernanceRetention",
		"Abdul's 2026-12-22 confirmation",
		"missing-anchor repair",
		"fetch the existing manifest",
		// m1: bucket-level default retention.
		"bucket default retention** to Compliance",
		// B2: Athena partition layout matches date=YYYY-MM-DD/.
		"PARTITIONED BY (`date` string)",
		"projection.date.type",
		"storage.location.template",
		// m2: egress wording.
		"169.254.0.0/16",
		"RFC1918",
		// m3: verify listing includes segments/.
		"`segments/`, `manifests/` and `anchors/`",
		// m4: ClickHouse explicit glob.
		"segments/date=*/*.parquet</url>",
		// m5: BigQuery gs:// clarification.
		"BigQuery cannot read the S3-compatible mirror bucket directly",
		// Required full e2e is explicit.
		"**Required full pipeline**",
		"object-lock/versioning",
		"12afc19ae8a8ab96a857344628f6b196b2521ce75e0c2827b44755857d497126",
		"855de7a32d21cde0164777658e92d96499021548155857fa8ad0a95dcf4df22e",
	} {
		if !strings.Contains(spec, want) {
			t.Errorf("docs/spec/event-log-mirror.md missing %q", want)
		}
	}
	for _, banned := range []string{
		"PARTITIONED BY (dt string)",
		"projection.dt.",
		"optional `s3:ListBucket`",
		"no Delete/Get/PutObjectRetention",
		"delete/read/retention-change",
		"write-only prefix-scoped",
		"private/link-local addresses only when",
	} {
		if strings.Contains(spec, banned) {
			t.Errorf("docs/spec/event-log-mirror.md still contains stale %q", banned)
		}
	}
	// Whitespace-tolerant guard so stale "prefix-scoped write-only" wording
	// cannot slip through a line wrap.
	for _, doc := range []struct{ name, text string }{{"docs/spec/event-log-mirror.md", spec}, {"docs/technical-design.md", readRepoFile(t, "docs/technical-design.md")}} {
		flat := strings.Join(strings.Fields(doc.text), " ")
		for _, stale := range []string{
			"prefix-scoped write-only",
			"write-only prefix-scoped",
			"delete/read/retention-change",
		} {
			if strings.Contains(flat, stale) {
				t.Errorf("%s still contains stale normalized wording %q", doc.name, stale)
			}
		}
	}

	// The canonical JCS vector lines must hash to the recorded object hashes.
	for _, vector := range []struct {
		line string
		hash string
	}{
		{
			`{"codec":"zstd","count":2,"first_prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","first_seq":1,"format":"parquet","last_hash":"c123a72fb268f992b08a85c1e7cd1fa73cf9d2050e7c8100a8eb670fc2b7f6a6","last_seq":2,"object_bytes":21,"object_key":"v1/orgs/822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757/segments/date=2026-12-19/seg-00000000000000000001-00000000000000000002-0123456789abcdef0123456789abcdef.parquet","object_sha256":"ddcfa65199891d2b420b2f90fa1e3602c38bf025020a2357c3b2dd2e7f9aae3a","org":"acme","org_sha256":"822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757","schema":"mc-event-mirror-v1","sealed_at":"2026-12-19T12:00:01.000000Z","segment_id":"0123456789abcdef0123456789abcdef","v":1,"writer_version":"mc 0.1.0"}`,
			"12afc19ae8a8ab96a857344628f6b196b2521ce75e0c2827b44755857d497126",
		},
		{
			`{"hash":"c123a72fb268f992b08a85c1e7cd1fa73cf9d2050e7c8100a8eb670fc2b7f6a6","manifest_key":"v1/orgs/822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757/manifests/date=2026-12-19/seg-00000000000000000001-00000000000000000002-0123456789abcdef0123456789abcdef.json","org":"acme","sealed_at":"2026-12-19T12:00:01.000000Z","seq":2,"v":1}`,
			"855de7a32d21cde0164777658e92d96499021548155857fa8ad0a95dcf4df22e",
		},
	} {
		if !strings.Contains(spec, vector.line) {
			t.Errorf("docs/spec/event-log-mirror.md missing canonical vector %s", vector.hash)
			continue
		}
		sum := sha256.Sum256([]byte(vector.line))
		if got := hex.EncodeToString(sum[:]); got != vector.hash {
			t.Errorf("vector SHA-256 = %s, want %s", got, vector.hash)
		}
	}

	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"docs/spec/event-log-mirror.md",
		"| `mirror` (optional",
		"mirror_state",
		"mc_mirror",
		"00019_event_mirror.sql",
		"secrets/mirror.sops.yaml",
		"secrets/mirror-read.sops.yaml",
		"Compliance",
		"365 days",
		"mc audit verify --mirror",
		"MinIO + ClickHouse",
		"Optional MinIO + ClickHouse e2e pipeline",
		"M4 note — off-host event-log mirror (#72",
		"Off-host event-log mirror implementation and M4 executable/nightly tests",
		"prefix-scoped read+write",
		"mirror_bucket_prerequisite",
		"169.254.0.0/16",
		"RFC1918",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	for _, banned := range []string{
		"write-only S3 mirror credentials",
		"write-only prefix-scoped S3 credentials",
		"prefix-scoped write-only mirror credentials",
		"write-only prefix-scoped S3 SigV4",
		"delete/read/retention-change",
		"private/link-local S3 addresses are allowed only",
	} {
		if strings.Contains(tech, banned) {
			t.Errorf("docs/technical-design.md still contains stale %q", banned)
		}
	}
	if !strings.Contains(sectionText(tech, "## Change log"), "Event-log off-host mirror design accepted (#72, docs-only)") {
		t.Error("docs/technical-design.md Change log has no #72 docs-PR row")
	}
	if !strings.Contains(sectionText(tech, "## Open items"), "MinIO + ClickHouse") {
		t.Error("docs/technical-design.md Open items missing the #72 M4/MinIO+ClickHouse item")
	}

	product := readRepoFile(t, "docs/product.md")
	if !strings.Contains(product, "| Mirror lag | The off-host event-log mirror is behind, unreachable, or failed verification |") {
		t.Error("docs/product.md Alerts table missing the approved Mirror lag row")
	}
}
