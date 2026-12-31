//go:build mirrore2e

package mirror

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/verify"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
)

func TestS_115_MirrorDeployAndFullPipeline(t *testing.T) {
	r := newRunEnv(t)
	ev := r.ev
	var initialDedupRows int

	// ---- S-115-1: optional compose profile, pinned images, network edges ----
	t.Run("S-115-1 compose profiles and network edges", func(t *testing.T) {
		// Default compose has no mirror services.
		out, err := r.composeProfile("", "config", "--services")
		if err != nil {
			t.Fatalf("default compose config --services: %v\n%s", err, boundedLog(out))
		}
		if strings.TrimSpace(out) != "" {
			t.Fatalf("default compose includes services: %q", boundedLog(out))
		}
		// Production mirror profile validates with the dummy MC_IMAGE pin and
		// is not launched in local e2e.
		out, err = r.composeProfile("mirror", "config", "--services")
		if err != nil {
			t.Fatalf("mirror profile config --services: %v\n%s", err, boundedLog(out))
		}
		if strings.TrimSpace(out) != "mirror" {
			t.Fatalf("mirror profile services = %q, want mirror only", boundedLog(out))
		}
		out, err = r.composeProfile("mirror", "config")
		if err != nil {
			t.Fatalf("mirror profile config: %v\n%s", err, boundedLog(out))
		}
		if strings.Contains(out, "published:") || strings.Contains(out, "ports:") {
			t.Fatalf("mirror profile publishes ports")
		}
		ev.set("compose", map[string]any{
			"file":                "deploy/compose/compose.mirror.yaml",
			"profiles":            []string{"mirror-e2e", "mirror"},
			"default_services":    []string{},
			"mirror_e2e_services": []string{"clickhouse", "object-store"},
			"mirror_services":     []string{"mirror"},
			"production_launched": false,
		})

		// Pull/ensure every pinned image (including the bucket-init mcli
		// image, which is not a compose service) before starting compose, so
		// a fresh host/CI runner with an empty image cache passes as well.
		r.assertImagePins()
		r.startCompose()
		r.waitStoreReady()
		r.waitClickHouseReady()
		r.assertInternalNetworkAndPorts()
		ev.set("images", map[string]any{
			"silo":               pinnedSiloImage,
			"mcli":               pinnedMcliImage,
			"clickhouse":         pinnedClickHouseImage,
			"digests_ok":         true,
			"pull_on_missing":    true,
			"pulled_this_run":    sortedKeys(r.imagesPulled),
			"pulled_this_run_by": r.imagesPulled,
		})
		ev.set("network", map[string]any{
			"internal_network": r.project + "_mirror-e2e-internal",
			"internal":         true,
			"published_ports":  "none",
			"test_edge":        "host loopback forwarder " + r.forwardAddr + " -> object-store:9000 (internal network)",
			"clickhouse_ports": "none",
		})
	})

	// ---- S-115-2: bucket init, WORM, IAM, conditional writes ----
	t.Run("S-115-2 bucket init WORM IAM conditional writes", func(t *testing.T) {
		ctx := context.Background()
		if err := r.admin.createLockedBucket(ctx, r.bucket, 365); err != nil {
			t.Fatalf("bucket init: %v", err)
		}
		bucketPolicy := r.renderPolicy(filepath.Join("deploy", "mirror", "policies", "bucket-policy.json"))
		if err := r.admin.putBucketPolicy(ctx, r.bucket, bucketPolicy); err != nil {
			t.Fatalf("apply bucket policy: %v", err)
		}
		policyResp, err := r.admin.getBucketPolicy(ctx, r.bucket)
		if err != nil {
			t.Fatalf("get bucket policy: %v", err)
		}
		if policyResp.status != http.StatusOK {
			t.Fatalf("GetBucketPolicy status=%d code=%s", policyResp.status, policyResp.errorCode())
		}
		policyBody := string(policyResp.body)
		if !strings.Contains(policyBody, "DenyInsecureTransport") ||
			!strings.Contains(policyBody, "aws:SecureTransport") ||
			strings.Contains(policyBody, "REST-QUERY-STRING") ||
			strings.Contains(policyBody, "s3:authType") {
			t.Fatalf("GetBucketPolicy did not round-trip the checked-in SecureTransport deny policy: %s", boundedLog(policyBody))
		}
		ev.set("bucket_policy", map[string]any{
			"template":                "deploy/mirror/policies/bucket-policy.json",
			"applied":                 true,
			"roundtrip_ok":            true,
			"secure_transport_denied": true,
			"anonymous_semantics":     "private bucket (no Allow statements; anonymous set private) so anonymous requests are default-denied",
		})
		mirrorPolicy := r.renderPolicy(filepath.Join("deploy", "mirror", "policies", "mirror-policy.json"))
		readPolicy := r.renderPolicy(filepath.Join("deploy", "mirror", "policies", "mirror-read-policy.json"))
		if err := r.admin.addCannedPolicy(ctx, "mc-mirror-policy", mirrorPolicy); err != nil {
			t.Fatalf("mirror policy: %v", err)
		}
		if err := r.admin.addCannedPolicy(ctx, "mc-mirror-read-policy", readPolicy); err != nil {
			t.Fatalf("mirror-read policy: %v", err)
		}
		if err := r.admin.addUser(ctx, r.mirrorCreds); err != nil {
			t.Fatalf("mirror user: %v", err)
		}
		if err := r.admin.addUser(ctx, r.readCreds); err != nil {
			t.Fatalf("mirror-read user: %v", err)
		}
		if err := r.admin.setUserPolicy(ctx, r.mirrorCreds.access, "mc-mirror-policy"); err != nil {
			t.Fatalf("attach mirror policy: %v", err)
		}
		if err := r.admin.setUserPolicy(ctx, r.readCreds.access, "mc-mirror-read-policy"); err != nil {
			t.Fatalf("attach mirror-read policy: %v", err)
		}

		state, err := verify.CheckBucketPrerequisites(ctx, r.readS3)
		if err != nil {
			t.Fatalf("bucket prerequisites: %v", err)
		}
		if !state.PrerequisiteOK() {
			t.Fatalf("bucket prerequisites problems: %v", state.Problems())
		}
		if state.Versioning != s3.VersioningEnabled || state.ObjectLockEnabled != "Enabled" ||
			state.DefaultRetention == nil || state.DefaultRetention.Mode != "COMPLIANCE" || state.DefaultRetention.Days != 365 {
			t.Fatalf("bucket prerequisites state = %+v", state)
		}
		ev.set("bucket", map[string]any{
			"versioning":             string(state.Versioning),
			"object_lock":            state.ObjectLockEnabled,
			"default_retention":      "COMPLIANCE",
			"default_retention_days": state.DefaultRetention.Days,
			"prerequisite_ok":        true,
		})

		// Mirror identity allowed: prefix Put/Get/List + multipart list/abort.
		probeKey := r.prefix + "/e2e-probe/probe-" + randHex(t, 4) + ".txt"
		probeBytes := []byte("probe-one-" + randHex(t, 6))
		putRes, err := r.mirrorS3.PutObject(ctx, probeKey, s3.BytesPayload(probeBytes), s3.PutOptions{IfNoneMatch: "*"})
		if err != nil {
			t.Fatalf("mirror PutObject probe: %v", err)
		}
		got, err := r.mirrorS3.GetObject(ctx, probeKey, 4096)
		if err != nil {
			t.Fatalf("mirror GetObject probe: %v", err)
		}
		gotBytes, err := io.ReadAll(io.LimitReader(got.Body, 4096))
		_ = got.Body.Close()
		if err != nil || !bytes.Equal(gotBytes, probeBytes) {
			t.Fatalf("mirror GetObject probe content mismatch: %v", err)
		}
		listed, err := r.mirrorS3.ListObjectsV2(ctx, s3.ListObjectsV2Input{Prefix: r.prefix + "/e2e-probe/", MaxKeys: 100})
		if err != nil {
			t.Fatalf("mirror ListObjectsV2 prefix: %v", err)
		}
		foundProbe := false
		for _, o := range listed.Contents {
			if o.Key == probeKey {
				foundProbe = true
			}
		}
		if !foundProbe {
			t.Fatalf("mirror ListObjectsV2 did not return probe key")
		}
		mpKey := r.prefix + "/e2e-probe/mp-" + randHex(t, 4)
		uploadID, err := r.mirrorS3.CreateMultipartUpload(ctx, mpKey, s3.PutOptions{})
		if err != nil {
			t.Fatalf("mirror CreateMultipartUpload: %v", err)
		}
		part, err := r.mirrorS3.UploadPart(ctx, mpKey, uploadID, 1, s3.BytesPayload([]byte("part-one")))
		if err != nil {
			t.Fatalf("mirror UploadPart: %v", err)
		}
		parts, err := r.mirrorS3.ListParts(ctx, mpKey, uploadID, s3.ListPartsInput{MaxParts: 10})
		if err != nil || len(parts.Parts) != 1 || parts.Parts[0].PartNumber != part.PartNumber {
			t.Fatalf("mirror ListParts: %v parts=%+v", err, parts.Parts)
		}
		if err := r.mirrorS3.AbortMultipartUpload(ctx, mpKey, uploadID); err != nil {
			t.Fatalf("mirror AbortMultipartUpload: %v", err)
		}

		var iamEvidence []map[string]any
		record := func(name string, ok bool, status int, code string) {
			iamEvidence = append(iamEvidence, map[string]any{"name": name, "ok": ok, "status": status, "code": code})
			if !ok {
				t.Errorf("IAM assertion %s failed: status=%d code=%s", name, status, code)
			}
		}

		// Bucket policy hardening: anonymous requests are denied (private
		// bucket default-deny) and plaintext HTTP is refused by the TLS-only
		// store. The checked-in template also denies s3:* when
		// aws:SecureTransport is false, verified by Put/GetBucketPolicy above.
		anonPut, err := r.raw.doUnsigned(ctx, http.MethodPut, "/"+r.bucket+"/"+r.prefix+"/e2e-probe/anon-"+randHex(t, 4), nil, []byte("anon"), nil)
		if err != nil {
			t.Fatalf("anonymous PutObject probe: %v", err)
		}
		record("anonymous_put_denied", anonPut.status == http.StatusForbidden && anonPut.errorCode() == "AccessDenied", anonPut.status, anonPut.errorCode())
		anonGet, err := r.raw.doUnsigned(ctx, http.MethodGet, "/"+r.bucket+"/"+probeKey, nil, nil, nil)
		if err != nil {
			t.Fatalf("anonymous GetObject probe: %v", err)
		}
		record("anonymous_get_denied", anonGet.status == http.StatusForbidden && anonGet.errorCode() == "AccessDenied", anonGet.status, anonGet.errorCode())
		anonList, err := r.raw.doUnsigned(ctx, http.MethodGet, "/"+r.bucket, map[string]string{"list-type": "2"}, nil, nil)
		if err != nil {
			t.Fatalf("anonymous ListObjectsV2 probe: %v", err)
		}
		record("anonymous_list_denied", anonList.status == http.StatusForbidden && anonList.errorCode() == "AccessDenied", anonList.status, anonList.errorCode())
		plainResp, plainErr := (&http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{Proxy: nil},
		}).Get("http://127.0.0.1:" + strconv.Itoa(r.port) + "/" + r.bucket + "/" + probeKey)
		plainStatus, plainCode := 0, ""
		plainRefused := plainErr != nil
		if plainResp != nil {
			plainStatus = plainResp.StatusCode
			plainRefused = plainRefused || plainResp.StatusCode != http.StatusOK
			_ = plainResp.Body.Close()
		}
		if plainErr != nil {
			plainCode = "tls_required"
		}
		record("plain_http_refused", plainRefused, plainStatus, plainCode)

		// Conditional overwrite is refused without replacing bytes.
		_, err = r.mirrorS3.PutObject(ctx, probeKey, s3.BytesPayload([]byte("probe-two-"+randHex(t, 6))), s3.PutOptions{IfNoneMatch: "*"})
		var se *s3.Error
		condRefused := errors.As(err, &se) && se.IsConditional()
		record("conditional_overwrite_refused", condRefused, errorStatus(err), errorCode(err))
		// Original bytes/hash remain readable.
		got, err = r.readS3.GetObject(ctx, probeKey, 4096)
		if err != nil {
			t.Fatalf("read probe after conditional refusal: %v", err)
		}
		afterBytes, err := io.ReadAll(io.LimitReader(got.Body, 4096))
		_ = got.Body.Close()
		if err != nil || !bytes.Equal(afterBytes, probeBytes) {
			t.Fatalf("probe bytes changed after conditional refusal")
		}
		probeHash := sha256HexOf(probeBytes)

		// Denied actions for the mirror identity: typed/raw 403 AccessDenied.
		expectDenied := func(name string, creds testCreds, method, path string, query map[string]string, body []byte, headers map[string]string) {
			resp, err := r.raw.do(ctx, creds, method, path, query, body, headers)
			if err != nil {
				t.Fatalf("raw %s: %v", name, err)
			}
			ok := (resp.status == http.StatusForbidden || resp.status == http.StatusBadRequest) && resp.errorCode() == "AccessDenied"
			record(name, ok, resp.status, resp.errorCode())
		}
		// Mirror: delete/delete version/retention/legal hold/bypass/outside/bucket admin.
		expectDenied("mirror_delete_object", r.mirrorCreds, http.MethodDelete, "/"+r.bucket+"/"+probeKey, nil, nil, nil)
		if putRes.VersionID != "" {
			expectDenied("mirror_delete_version", r.mirrorCreds, http.MethodDelete, "/"+r.bucket+"/"+probeKey, map[string]string{"versionId": putRes.VersionID}, nil, nil)
			expectDenied("mirror_bypass_governance", r.mirrorCreds, http.MethodDelete, "/"+r.bucket+"/"+probeKey, map[string]string{"versionId": putRes.VersionID}, nil, map[string]string{
				"x-amz-bypass-governance-retention": "true",
			})
		}
		retentionBody := []byte(`<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>2030-01-01T00:00:00Z</RetainUntilDate></Retention>`)
		expectDenied("mirror_put_retention", r.mirrorCreds, http.MethodPut, "/"+r.bucket+"/"+probeKey, map[string]string{"retention": ""}, retentionBody, map[string]string{
			"Content-MD5": contentMD5(retentionBody),
		})
		legalBody := []byte(`<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>ON</Status></LegalHold>`)
		expectDenied("mirror_put_legalhold", r.mirrorCreds, http.MethodPut, "/"+r.bucket+"/"+probeKey, map[string]string{"legal-hold": ""}, legalBody, map[string]string{
			"Content-MD5": contentMD5(legalBody),
		})
		outsideKey := "outside/" + randHex(t, 4) + ".txt"
		if err := r.admin.putOutsideObject(ctx, r.bucket, outsideKey, []byte("outside")); err != nil {
			t.Fatalf("put outside object: %v", err)
		}
		expectDenied("mirror_get_outside_prefix", r.mirrorCreds, http.MethodGet, "/"+r.bucket+"/"+outsideKey, nil, nil, nil)
		expectDenied("mirror_list_outside_prefix", r.mirrorCreds, http.MethodGet, "/"+r.bucket, map[string]string{"list-type": "2", "prefix": "outside/"}, nil, nil)
		expectDenied("mirror_get_bucket_versioning", r.mirrorCreds, http.MethodGet, "/"+r.bucket, map[string]string{"versioning": ""}, nil, nil)
		expectDenied("mirror_get_bucket_object_lock", r.mirrorCreds, http.MethodGet, "/"+r.bucket, map[string]string{"object-lock": ""}, nil, nil)
		expectDenied("mirror_list_multipart_uploads", r.mirrorCreds, http.MethodGet, "/"+r.bucket, map[string]string{"uploads": ""}, nil, nil)
		verBody := []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`)
		expectDenied("mirror_put_bucket_versioning", r.mirrorCreds, http.MethodPut, "/"+r.bucket, map[string]string{"versioning": ""}, verBody, map[string]string{
			"Content-MD5": contentMD5(verBody),
		})
		// Mirror-read: no writes/delete/retention; prefix Get/List and bucket metadata allowed above.
		expectDenied("read_put_object", r.readCreds, http.MethodPut, "/"+r.bucket+"/"+r.prefix+"/e2e-probe/read-write-"+randHex(t, 4), nil, []byte("no"), nil)
		expectDenied("read_delete_object", r.readCreds, http.MethodDelete, "/"+r.bucket+"/"+probeKey, nil, nil, nil)
		expectDenied("read_put_retention", r.readCreds, http.MethodPut, "/"+r.bucket+"/"+probeKey, map[string]string{"retention": ""}, retentionBody, map[string]string{
			"Content-MD5": contentMD5(retentionBody),
		})
		expectDenied("read_get_outside_prefix", r.readCreds, http.MethodGet, "/"+r.bucket+"/"+outsideKey, nil, nil, nil)
		expectDenied("read_list_outside_prefix", r.readCreds, http.MethodGet, "/"+r.bucket, map[string]string{"list-type": "2", "prefix": "outside/"}, nil, nil)
		expectDenied("read_put_bucket_versioning", r.readCreds, http.MethodPut, "/"+r.bucket, map[string]string{"versioning": ""}, verBody, map[string]string{
			"Content-MD5": contentMD5(verBody),
		})

		// WORM: root admin delete of the retained object version is refused and
		// the original bytes/hash remain readable. Deleting by version id (not a
		// delete marker) must fail in Compliance mode.
		if putRes.VersionID == "" {
			t.Fatalf("object-lock bucket PutObject returned no version id")
		}
		delResp, err := r.admin.deleteObjectVersion(ctx, r.bucket, probeKey, putRes.VersionID)
		if err != nil {
			t.Fatalf("root delete version attempt: %v", err)
		}
		wormRefused := delResp.status >= 400 && delResp.status < 500
		record("retained_delete_refused", wormRefused, delResp.status, delResp.errorCode())
		got, err = r.readS3.GetObject(ctx, probeKey, 4096)
		if err != nil {
			t.Fatalf("probe unreadable after retained delete refusal: %v", err)
		}
		finalBytes, err := io.ReadAll(io.LimitReader(got.Body, 4096))
		_ = got.Body.Close()
		if err != nil || !bytes.Equal(finalBytes, probeBytes) || sha256HexOf(finalBytes) != probeHash {
			t.Fatalf("probe bytes/hash changed after refused retained delete")
		}
		record("retained_bytes_unchanged", sha256HexOf(finalBytes) == probeHash, 0, "")

		ev.set("iam", map[string]any{
			"assertions":            iamEvidence,
			"probe_sha256":          probeHash,
			"mirror_allowed":        []string{"ListBucketPrefix", "GetObject", "PutObjectIfNoneMatch", "CreateMultipartUpload", "UploadPart", "ListMultipartUploadParts", "AbortMultipartUpload"},
			"mirror_denied":         []string{"DeleteObject", "DeleteObjectVersion", "PutObjectRetention", "PutObjectLegalHold", "BypassGovernanceRetention", "GetObjectOutsidePrefix", "ListBucketOutsidePrefix", "GetBucketVersioning", "GetBucketObjectLockConfiguration", "ListMultipartUploads", "PutBucketVersioning"},
			"mirror_read_allowed":   []string{"GetBucketVersioning", "GetBucketObjectLockConfiguration", "GetObjectPrefix", "ListBucketPrefix"},
			"mirror_read_denied":    []string{"PutObject", "DeleteObject", "PutObjectRetention", "GetObjectOutsidePrefix", "ListBucketOutsidePrefix", "PutBucketVersioning"},
			"anonymous_allowed":     []string{},
			"plain_http_refused":    plainRefused,
			"conditional_refused":   condRefused,
			"worm_delete_refused":   wormRefused,
			"bucket_policy_applied": true,
		})
	})

	g := newGateFixture(r)

	// ---- S-115-3: real event flow -> mirror backfill -> verify/doctor -> ClickHouse ----
	t.Run("S-115-3 backfill verify doctor ClickHouse", func(t *testing.T) {
		// Held workflow PR and clean README PR; merge the clean PR.
		heldHead, _ := g.openPRAndWait(t, "ci-edit", "workflow change "+r.canary, map[string]string{
			".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n",
		}, "edit workflow")
		rowsAfterHeld := g.snapshotEvents(t)
		assertDecisionOutcome(t, rowsAfterHeld, heldHead, "held", "failure")

		cleanHead, docsPR := g.openPRAndWait(t, "docs-edit", "docs change "+r.canary, map[string]string{
			"README.md": "docs edit " + r.canary + "\n",
		}, "edit docs")
		rowsAfterClean := g.snapshotEvents(t)
		assertDecisionOutcome(t, rowsAfterClean, cleanHead, "approved", "success")
		g.mergePR(t, docsPR)

		head := g.head(t)
		truth := g.snapshotEvents(t)
		if int64(len(truth)) != head.Seq {
			t.Fatalf("event rows %d != head seq %d", len(truth), head.Seq)
		}
		for _, row := range truth {
			ev.addForbidden(string(row.Body))
		}
		truthCounts := typeCounts(truth)
		ev.set("postgres_before_outage", map[string]any{
			"events":      len(truth),
			"head_seq":    head.Seq,
			"head_hash":   head.hashHex(),
			"type_counts": truthCounts,
		})

		mp := startMirrorProcess(t, r)
		_ = mp

		state := g.waitMirrorCaughtUp(t, head, 150*time.Second)
		if state.LastError != "" || state.Failures != 0 {
			t.Fatalf("mirror state not clean after backfill: %+v", state)
		}

		objects := r.assertMirrorObjects(t, head, state)
		ev.set("mirror_backfill", map[string]any{
			"state":   state.fields(),
			"objects": objects.summary(),
		})

		verifyOut, verifyCode := r.runVerifyMirror(t, g, "backfill")
		if verifyCode != 0 {
			t.Fatalf("mc audit verify --mirror exit=%d output=%q", verifyCode, boundedLog(verifyOut))
		}
		wantOK := fmt.Sprintf("ok org=%q events=%d head=%s mirror_head=%d:%s", r.org, len(truth), head.hashHex(), head.Seq, head.hashHex())
		if !strings.Contains(verifyOut, wantOK) {
			t.Fatalf("mc audit verify --mirror output mismatch: got %q want %q", boundedLog(verifyOut), wantOK)
		}
		if strings.Contains(verifyOut, "FAIL") || strings.Contains(verifyOut, "WARN") {
			t.Fatalf("mc audit verify --mirror unexpected FAIL/WARN: %q", boundedLog(verifyOut))
		}
		r.assertCleanOutput(t, verifyOut, truth)
		doctorOut, doctorCode := r.runDoctorHost(t, g)
		if doctorCode != 0 {
			t.Fatalf("mc doctor --host exit=%d output=%s", doctorCode, boundedLog(doctorOut))
		}
		r.assertDoctorOK(t, doctorOut)
		ev.set("verify_output_backfill", boundedLog(verifyOut))
		ev.set("doctor_output", boundedLog(doctorOut))
		ev.set("verify_doctor_backfill", map[string]any{
			"verify_exit":   verifyCode,
			"verify_ok":     true,
			"verify_events": len(truth),
			"verify_head":   head.hashHex(),
			"doctor_exit":   doctorCode,
			"doctor_all_ok": true,
		})

		ch := r.loadClickHouse(t, "mc_events", truth, false)
		chCheck := r.assertClickHouseMatches(t, "mc_events", truth, ch, false)
		ev.set("clickhouse_initial", chCheck)

		// Prepare the ReplacingMergeTree dedupe table with the pre-outage
		// snapshot. Background merges are stopped so S-115-4's incremental
		// append deterministically re-inserts duplicate rows before FINAL
		// dedupes them on (org, seq).
		r.clickhouseQuery(clickHouseDedupDDL)
		r.clickhouseQuery("SYSTEM STOP MERGES mc_events_dedup")
		r.clickhouseQuery(clickHouseDedupInsert)
		var parseErr error
		initialDedupRows, parseErr = strconv.Atoi(strings.TrimSpace(r.clickhouseQuery("SELECT count() FROM mc_events_dedup")))
		if parseErr != nil {
			t.Fatalf("parse initial mc_events_dedup count: %v", parseErr)
		}
		if initialDedupRows != len(truth) {
			t.Fatalf("initial mc_events_dedup rows = %d, want %d", initialDedupRows, len(truth))
		}
	})

	// ---- S-115-4: store outage/restart, gate unaffected, catch-up, incremental load ----
	t.Run("S-115-4 outage restart catch-up incremental load", func(t *testing.T) {
		beforeHead := g.head(t)
		r.mustCompose("stop", "object-store")
		outageStart := time.Now().UTC()

		// Real gate flow while the object store is down: Postgres advances and
		// the gate settles/merges normally.
		outageHead, outagePR := g.openPRAndWait(t, "mirror-outage", "outage change "+r.canary, map[string]string{
			"README.md": "outage edit " + r.canary + "\n",
		}, "outage change")
		rowsDuringOutage := g.snapshotEvents(t)
		assertDecisionOutcome(t, rowsDuringOutage, outageHead, "approved", "success")
		g.mergePR(t, outagePR)
		afterHead := g.head(t)
		if afterHead.Seq <= beforeHead.Seq {
			t.Fatalf("event head did not advance during outage: before=%d after=%d", beforeHead.Seq, afterHead.Seq)
		}
		for _, row := range rowsDuringOutage {
			ev.addForbidden(string(row.Body))
		}

		state := g.waitMirrorFailure(t, 90*time.Second)
		if state.Failures <= 0 || state.LastError == "" {
			t.Fatalf("mirror failure state missing during outage: %+v", state)
		}
		if len(state.LastError) > 512 {
			t.Fatalf("last_error too long (%d bytes)", len(state.LastError))
		}
		r.assertNoSecretText(t, "mirror_state.last_error", state.LastError)

		// No-flag audit verify still succeeds with the mirror unreachable.
		baseEnv := r.baseMCEv()
		noFlagCode, noFlagOut := r.execMC(baseEnv, "audit", "verify", "--org", r.org, "--dsn", r.ownerDSN)
		if noFlagCode != 0 || !strings.Contains(noFlagOut, `ok org="`+r.org+`"`) {
			t.Fatalf("no-flag mc audit verify during outage exit=%d output=%q", noFlagCode, boundedLog(noFlagOut))
		}

		// Restart the store; same mirror process catches up without reset.
		r.mustCompose("start", "object-store")
		r.waitStoreReady()
		restartAt := time.Now().UTC()
		caughtUp := g.waitMirrorCaughtUp(t, afterHead, 240*time.Second)
		if caughtUp.Failures != 0 || caughtUp.LastError != "" {
			t.Fatalf("mirror state not clean after catch-up: %+v", caughtUp)
		}
		objects := r.assertMirrorObjects(t, afterHead, caughtUp)
		if objects.segments < 2 {
			t.Fatalf("expected a new segment after outage, segments=%d", objects.segments)
		}
		verifyOut, verifyCode := r.runVerifyMirror(t, g, "after-outage")
		if verifyCode != 0 {
			t.Fatalf("mc audit verify --mirror after outage exit=%d output=%q", verifyCode, boundedLog(verifyOut))
		}
		truth := g.snapshotEvents(t)
		r.assertCleanOutput(t, verifyOut, truth)
		wantOK := fmt.Sprintf("ok org=%q events=%d head=%s mirror_head=%d:%s", r.org, len(truth), afterHead.hashHex(), afterHead.Seq, afterHead.hashHex())
		if !strings.Contains(verifyOut, wantOK) {
			t.Fatalf("mc audit verify --mirror after outage output mismatch: got %q want %q", boundedLog(verifyOut), wantOK)
		}

		ev.set("outage", map[string]any{
			"stopped_at":               outageStart.Format(time.RFC3339Nano),
			"restarted_at":             restartAt.Format(time.RFC3339Nano),
			"head_before_seq":          beforeHead.Seq,
			"head_after_seq":           afterHead.Seq,
			"gate_flow_succeeded":      true,
			"failure_state":            state.fields(),
			"no_flag_verify_exit":      noFlagCode,
			"catch_up_ms":              time.Since(restartAt).Milliseconds(),
			"caught_up_state":          caughtUp.fields(),
			"objects_after_outage":     objects.summary(),
			"verify_after_outage_exit": verifyCode,
		})

		// Incremental ReplacingMergeTree load: append the current mirror glob
		// (old segments + new outage segment) into the table that already
		// holds the pre-outage snapshot. This re-inserts the pre-outage rows
		// as duplicates; merges are stopped so the raw table contains both
		// copies, and FINAL must dedupe on (org, seq) to exactly Postgres.
		r.clickhouseQuery(clickHouseDedupInsert)
		rawOut := strings.TrimSpace(r.clickhouseQuery("SELECT count() FROM mc_events_dedup"))
		rawCount, parseErr := strconv.Atoi(rawOut)
		if parseErr != nil {
			t.Fatalf("parse raw mc_events_dedup count: %v", parseErr)
		}
		wantRaw := initialDedupRows + len(truth)
		if rawCount != wantRaw || rawCount <= len(truth) {
			t.Fatalf("mc_events_dedup raw rows before FINAL = %d, want %d (%d initial + %d appended; must include duplicates)", rawCount, wantRaw, initialDedupRows, len(truth))
		}
		dedupLoad := &clickHouseLoad{describe: r.describeClickHouse(t, "mc_events_dedup")}
		chCheck := r.assertClickHouseMatches(t, "mc_events_dedup", truth, dedupLoad, true)
		r.clickhouseQuery("SYSTEM START MERGES mc_events_dedup")
		chCheck["table"] = "mc_events_dedup"
		chCheck["engine"] = "ReplacingMergeTree FINAL"
		chCheck["incremental_appends"] = 2
		chCheck["raw_rows_before_final"] = rawCount
		chCheck["duplicate_rows_deduped"] = rawCount - len(truth)
		chCheck["includes_outage_events"] = true
		ev.set("clickhouse_incremental", chCheck)
	})

	// ---- S-115-6: egress policy (doctor rejects disallowed endpoints without dialing) ----
	t.Run("S-115-6 egress policy checks", func(t *testing.T) {
		for _, endpoint := range []string{"http://169.254.169.254", "http://example.com"} {
			start := time.Now()
			env := r.mirrorMCEvForVerify()
			for i := range env {
				if strings.HasPrefix(env[i], "MC_MIRROR_S3_ENDPOINT=") {
					env[i] = "MC_MIRROR_S3_ENDPOINT=" + endpoint
				}
			}
			code, out := r.execMC(env,
				"doctor", "--host",
				"--secrets-dir", r.secretsDir,
				"--age-identity-file", r.readKeyPath)
			if code != 1 {
				t.Fatalf("mc doctor --host endpoint %s exit=%d, want 1; output=%s", endpoint, code, boundedLog(out))
			}
			if elapsed := time.Since(start); elapsed > 15*time.Second {
				t.Fatalf("mc doctor --host endpoint %s took %s (should not dial refused endpoints)", endpoint, elapsed)
			}
			var report struct {
				Schema   string `json:"schema"`
				Findings []struct {
					ID     string `json:"id"`
					Status string `json:"status"`
				} `json:"findings"`
			}
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode doctor egress report: %v", err)
			}
			egressError := false
			for _, f := range report.Findings {
				if f.ID == "EGRESS" && f.Status == "error" {
					egressError = true
				}
			}
			if !egressError {
				t.Fatalf("mc doctor --host endpoint %s did not report EGRESS error: %s", endpoint, boundedLog(out))
			}
		}
		ev.set("egress_policy", map[string]any{
			"metadata_refused_no_dial":  true,
			"http_non_loopback_refused": true,
			"proxy_self_test":           "pending M4 egress task (compose internal-only networks + doctor EGRESS enforced)",
		})
	})

	// ---- S-115-5: allowlisted evidence secret scan + cleanup ----
	t.Run("S-115-5 cleanup", func(t *testing.T) {
		if err := r.cleanupAll(t, g); err != nil {
			t.Errorf("cleanup errors: %v", err)
		}
		if !r.composeDownOK() {
			t.Errorf("compose down did not complete cleanly: %v", r.composeDownErr)
		}
		// Verify with compose while the run dir (admin env file) still exists.
		out, err := r.composeProfile("mirror-e2e", "ps", "-a", "-q")
		if err != nil {
			t.Fatalf("compose ps after cleanup: %v\n%s", err, boundedLog(out))
		}
		if strings.TrimSpace(out) != "" {
			t.Fatalf("containers remain after cleanup: %q", strings.TrimSpace(out))
		}
		volOut, err := r.dockerOut("volume", "ls", "-q", "--filter", "label=com.docker.compose.project="+r.project)
		if err != nil {
			t.Fatalf("docker volume ls after cleanup: %v\n%s", err, boundedLog(volOut))
		}
		if strings.TrimSpace(volOut) != "" {
			t.Fatalf("project volumes remain after cleanup: %q", strings.TrimSpace(volOut))
		}
		containerOut, err := r.dockerOut("ps", "-a", "-q", "--filter", "label=com.docker.compose.project="+r.project)
		if err != nil {
			t.Fatalf("docker ps after cleanup: %v\n%s", err, boundedLog(containerOut))
		}
		if strings.TrimSpace(containerOut) != "" {
			t.Fatalf("project containers remain after cleanup: %q", strings.TrimSpace(containerOut))
		}
		if err := os.RemoveAll(r.runDir); err != nil {
			t.Errorf("remove run dir: %v", err)
		}
		runDirRemoved := false
		if _, err := os.Stat(r.runDir); os.IsNotExist(err) {
			runDirRemoved = true
		} else {
			t.Errorf("run dir still exists after cleanup: %v", err)
		}
		devStackRemoved := false
		if _, err := os.Stat(filepath.Join(r.root, ".mc", r.stack)); os.IsNotExist(err) {
			devStackRemoved = true
		} else {
			t.Errorf("dev stack dir still exists after cleanup: %v", err)
		}
		ev.set("cleanup", map[string]any{
			"compose_down_ok":      r.composeDownOK(),
			"compose_down_volumes": r.composeDownOK(),
			"compose_down_ran":     r.composeDownRan,
			"compose_down_error":   errString(r.composeDownErr),
			"containers_remaining": 0,
			"volumes_remaining":    0,
			"run_dir_removed":      runDirRemoved,
			"dev_stack_removed":    devStackRemoved,
		})
	})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// ---- compose profile helper / cleanup ----

func (r *runEnv) composeProfile(profile string, args ...string) (string, error) {
	full := []string{"compose", "-f", r.composeFile}
	if profile != "" {
		full = append(full, "--profile", profile)
	}
	full = append(full, "-p", r.project)
	full = append(full, args...)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", full...)
	cmd.Dir = r.root
	cmd.Env = r.composeEnv
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func (r *runEnv) cleanupAll(t *testing.T, g *gateFixture) error {
	t.Helper()
	var errs []error
	if r.mirrorStop != nil {
		r.mirrorStop()
		r.mirrorStop = nil
	}
	if g != nil {
		g.stack.Stop()
	}
	if r.forwardStop != nil {
		r.forwardStop()
		r.forwardStop = nil
	}
	if r.composeUp {
		if err := r.composeDown(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *runEnv) renderPolicy(path string) []byte {
	r.t.Helper()
	data, err := os.ReadFile(filepath.Join(r.root, path))
	if err != nil {
		r.t.Fatalf("read policy template %s: %v", path, err)
	}
	s := string(data)
	s = strings.ReplaceAll(s, "<bucket>", r.bucket)
	s = strings.ReplaceAll(s, "<prefix>", r.prefix)
	return []byte(s)
}

// ---- mirror state / process ----

type mirrorStateRow struct {
	LastSeq      int64
	LastHash     string
	LastManifest string
	LastAnchor   string
	LastError    string
	Failures     int
}

func (s mirrorStateRow) fields() map[string]any {
	return map[string]any{
		"last_seq":             s.LastSeq,
		"last_hash":            s.LastHash,
		"last_manifest_key":    s.LastManifest,
		"last_anchor_key":      s.LastAnchor,
		"last_error_present":   s.LastError != "",
		"last_error":           s.LastError,
		"consecutive_failures": s.Failures,
	}
}

func (g *gateFixture) mirrorState(t *testing.T) (mirrorStateRow, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var s mirrorStateRow
	err := g.pool.QueryRow(ctx, `
		SELECT last_seq, encode(last_hash, 'hex'),
		       COALESCE(last_manifest_key, ''), COALESCE(last_anchor_key, ''),
		       COALESCE(last_error, ''), consecutive_failures
		FROM mirror_state WHERE org_id = $1`, g.r.org).
		Scan(&s.LastSeq, &s.LastHash, &s.LastManifest, &s.LastAnchor, &s.LastError, &s.Failures)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, false
	}
	if err != nil {
		t.Fatalf("query mirror_state: %v", err)
	}
	return s, true
}

func (g *gateFixture) waitMirrorCaughtUp(t *testing.T, head eventHead, timeout time.Duration) mirrorStateRow {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last mirrorStateRow
	for {
		if s, ok := g.mirrorState(t); ok {
			last = s
			if s.LastSeq == head.Seq && s.LastHash == head.hashHex() &&
				s.Failures == 0 && s.LastError == "" &&
				s.LastManifest != "" && s.LastAnchor != "" {
				return s
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("mirror did not catch up to head %d within %s; last=%+v\n%s",
				head.Seq, timeout, last, g.r.boundedComposeLogs())
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (g *gateFixture) waitMirrorFailure(t *testing.T, timeout time.Duration) mirrorStateRow {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last mirrorStateRow
	for {
		if s, ok := g.mirrorState(t); ok {
			last = s
			if s.Failures > 0 && s.LastError != "" {
				return s
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("mirror did not record failure within %s; last=%+v", timeout, last)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() < b.max {
		take := len(p)
		if b.buf.Len()+take > b.max {
			take = b.max - b.buf.Len()
		}
		_, _ = b.buf.Write(p[:take])
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type mirrorProc struct {
	r      *runEnv
	cmd    *exec.Cmd
	done   chan error
	stdout *cappedBuffer
	stderr *cappedBuffer
	ready  chan struct{}
	once   sync.Once
	waitSh chan struct{}
}

func startMirrorProcess(t *testing.T, r *runEnv) *mirrorProc {
	t.Helper()
	mp := &mirrorProc{
		r:      r,
		cmd:    exec.Command(mcBin, "mirror"),
		stdout: &cappedBuffer{max: 64 << 10},
		stderr: &cappedBuffer{max: 256 << 10},
		ready:  make(chan struct{}),
		done:   make(chan error, 1),
	}
	mp.cmd.Dir = r.root
	mp.cmd.Env = r.mirrorMCEv()
	stdoutPipe, err := mp.cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("mirror stdout pipe: %v", err)
	}
	stderrPipe, err := mp.cmd.StderrPipe()
	if err != nil {
		t.Fatalf("mirror stderr pipe: %v", err)
	}
	if err := mp.cmd.Start(); err != nil {
		t.Fatalf("start mc mirror: %v", err)
	}
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		first := true
		for sc.Scan() {
			line := sc.Text()
			_, _ = mp.stdout.Write([]byte(line + "\n"))
			if first {
				first = false
				var rec struct {
					Event string `json:"event"`
				}
				if json.Unmarshal([]byte(line), &rec) == nil && rec.Event == "ready" {
					close(mp.ready)
				}
			}
		}
	}()
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			_, _ = mp.stderr.Write([]byte(sc.Text() + "\n"))
		}
	}()
	go func() { mp.done <- mp.cmd.Wait() }()
	select {
	case <-mp.ready:
	case err := <-mp.done:
		t.Fatalf("mc mirror exited before ready: %v\nstderr: %s", err, boundedLog(mp.stderr.String()))
	case <-time.After(45 * time.Second):
		_ = mp.cmd.Process.Kill()
		t.Fatalf("timed out waiting for mc mirror ready line\nstderr: %s", boundedLog(mp.stderr.String()))
	}
	r.mirrorStop = mp.Stop
	r.t.Cleanup(func() {
		mp.Stop()
		r.assertNoSecretText(r.t, "mirror logs", mp.stdout.String()+mp.stderr.String())
	})
	return mp
}

func (mp *mirrorProc) Stop() {
	mp.once.Do(func() {
		if mp.cmd.Process == nil {
			return
		}
		_ = mp.cmd.Process.Signal(os.Interrupt)
		select {
		case <-mp.done:
		case <-time.After(10 * time.Second):
			_ = mp.cmd.Process.Kill()
			select {
			case <-mp.done:
			case <-time.After(5 * time.Second):
			}
		}
	})
}

func (r *runEnv) mirrorMCEv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"),
		"MC_DATABASE_URL=" + r.mirrorDSN,
		"MC_MIRROR_S3_ENDPOINT=https://127.0.0.1:" + strconv.Itoa(r.port),
		"MC_MIRROR_S3_REGION=us-east-1",
		"MC_MIRROR_S3_BUCKET=" + r.bucket,
		"MC_MIRROR_S3_PREFIX=" + r.prefix,
		"MC_MIRROR_S3_PATH_STYLE=true",
		"MC_MIRROR_POLL_INTERVAL=1s",
		"MC_SECRETS_DIR=" + r.secretsDir,
		"MC_AGE_IDENTITY_FILE=" + r.mirrorKeyPath,
		"SSL_CERT_FILE=" + r.caCertPath,
	}
}

func (r *runEnv) baseMCEv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"),
	}
}

func (r *runEnv) mirrorMCEvForVerify() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"),
		"MC_MIRROR_S3_ENDPOINT=https://127.0.0.1:" + strconv.Itoa(r.port),
		"MC_MIRROR_S3_REGION=us-east-1",
		"MC_MIRROR_S3_BUCKET=" + r.bucket,
		"MC_MIRROR_S3_PREFIX=" + r.prefix,
		"MC_MIRROR_S3_PATH_STYLE=true",
		"SSL_CERT_FILE=" + r.caCertPath,
	}
}

func (r *runEnv) runVerifyMirror(t *testing.T, g *gateFixture, label string) (string, int) {
	t.Helper()
	code, out := r.execMC(r.mirrorMCEvForVerify(),
		"audit", "verify", "--mirror", "--org", r.org,
		"--dsn", r.ownerDSN,
		"--secrets-dir", r.secretsDir,
		"--age-identity-file", r.readKeyPath)
	r.ev.set("verify_output_"+label, boundedLog(out))
	return out, code
}

func (r *runEnv) runDoctorHost(t *testing.T, g *gateFixture) (string, int) {
	t.Helper()
	code, out := r.execMC(r.mirrorMCEvForVerify(),
		"doctor", "--host",
		"--secrets-dir", r.secretsDir,
		"--age-identity-file", r.readKeyPath)
	return out, code
}

func (r *runEnv) assertDoctorOK(t *testing.T, out string) {
	t.Helper()
	var report struct {
		Schema   string `json:"schema"`
		Findings []struct {
			ID       string `json:"id"`
			Scope    string `json:"scope"`
			Status   string `json:"status"`
			Evidence string `json:"evidence"`
			Expected string `json:"expected"`
			Fix      string `json:"fix"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode mc doctor --host output: %v", err)
	}
	if report.Schema != "mc-doctor-host-v1" {
		t.Fatalf("doctor schema = %q", report.Schema)
	}
	var ids []string
	for _, f := range report.Findings {
		ids = append(ids, f.ID)
		if f.Scope != "host" || f.Status != "ok" {
			t.Fatalf("doctor finding %s scope=%s status=%s evidence=%s", f.ID, f.Scope, f.Status, f.Evidence)
		}
	}
	want := []string{"BUCKET", "CONFIG", "EGRESS", "REACHABLE"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("doctor finding ids = %v, want %v", ids, want)
	}
}

func (r *runEnv) assertCleanOutput(t *testing.T, output string, rows []eventRow) {
	t.Helper()
	r.assertNoSecretText(t, "command output", output)
	for _, row := range rows {
		if strings.Contains(output, string(row.Body)) {
			t.Fatalf("command output contains event body at seq %d", row.Seq)
		}
	}
}

func (r *runEnv) assertNoSecretText(t *testing.T, label, text string) {
	t.Helper()
	for _, secret := range r.secrets {
		if len(secret) >= 6 && strings.Contains(text, secret) {
			t.Fatalf("%s contains a generated secret or body canary", label)
		}
	}
	for _, re := range genericSecretPatterns {
		if re.MatchString(text) {
			t.Fatalf("%s matches generic secret pattern %s", label, re.String())
		}
	}
}

// ---- object/manifest/anchor assertions ----

type mirrorObjects struct {
	segments  int
	manifests int
	anchors   int
	keys      []map[string]any
	byKey     map[string][]byte
}

func (o *mirrorObjects) summary() map[string]any {
	return map[string]any{
		"segments":  o.segments,
		"manifests": o.manifests,
		"anchors":   o.anchors,
		"keys":      o.keys,
	}
}

func (r *runEnv) listOrgObjects(t *testing.T) []s3.ListedObject {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	prefix := r.prefix + "/v1/orgs/" + r.orgSHA + "/"
	var out []s3.ListedObject
	token := ""
	for {
		page, err := r.readS3.ListObjectsV2(ctx, s3.ListObjectsV2Input{
			Prefix:            prefix,
			ContinuationToken: token,
			MaxKeys:           1000,
		})
		if err != nil {
			t.Fatalf("list mirror objects: %v", err)
		}
		out = append(out, page.Contents...)
		if !page.IsTruncated {
			break
		}
		token = page.NextContinuationToken
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func (r *runEnv) assertMirrorObjects(t *testing.T, head eventHead, state mirrorStateRow) *mirrorObjects {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	layout := format.KeyLayout{Prefix: r.prefix}
	listed := r.listOrgObjects(t)
	if len(listed) == 0 {
		t.Fatalf("no mirror objects listed under org prefix")
	}
	out := &mirrorObjects{byKey: map[string][]byte{}}
	manifestKeys := map[string]format.Manifest{}
	anchorManifests := map[string]string{}
	for _, item := range listed {
		parsed, err := layout.ParseKey(item.Key)
		if err != nil {
			t.Fatalf("mirror object key outside layout: %v", err)
		}
		if parsed.OrgSHA256 != r.orgSHA {
			t.Fatalf("mirror object org sha mismatch")
		}
		fetch := func() []byte {
			obj, err := r.readS3.GetObject(ctx, item.Key, item.Size+1)
			if err != nil {
				t.Fatalf("fetch mirror object: %v", err)
			}
			data, err := io.ReadAll(io.LimitReader(obj.Body, item.Size+1))
			_ = obj.Body.Close()
			if err != nil {
				t.Fatalf("read mirror object: %v", err)
			}
			if int64(len(data)) != item.Size {
				t.Fatalf("mirror object size mismatch for %s", parsed.Kind)
			}
			out.byKey[item.Key] = data
			return data
		}
		switch parsed.Kind {
		case "segments":
			out.segments++
			data := fetch()
			out.keys = append(out.keys, map[string]any{
				"kind": "segment", "key": item.Key, "size": item.Size, "sha256": sha256HexOf(data),
			})
		case "manifests":
			out.manifests++
			data := fetch()
			manifest, err := format.DecodeManifest(data, r.prefix)
			if err != nil {
				t.Fatalf("decode manifest: %v", err)
			}
			manifestKeys[item.Key] = manifest
			out.keys = append(out.keys, map[string]any{
				"kind": "manifest", "key": item.Key, "size": item.Size, "sha256": sha256HexOf(data),
				"first_seq": manifest.FirstSeq, "last_seq": manifest.LastSeq,
				"object_key": manifest.ObjectKey, "object_sha256": manifest.ObjectSHA256,
				"object_bytes": manifest.ObjectBytes,
			})
		case "anchors":
			out.anchors++
			data := fetch()
			anchor, err := format.DecodeAnchor(data, r.prefix)
			if err != nil {
				t.Fatalf("decode anchor: %v", err)
			}
			anchorManifests[item.Key] = anchor.ManifestKey
			out.keys = append(out.keys, map[string]any{
				"kind": "anchor", "key": item.Key, "size": item.Size, "sha256": sha256HexOf(data),
				"seq": anchor.Seq, "hash": anchor.Hash, "manifest_key": anchor.ManifestKey,
			})
		default:
			t.Fatalf("unexpected object kind")
		}
	}
	if out.manifests == 0 || out.anchors != out.manifests {
		t.Fatalf("manifest/anchor counts = %d/%d", out.manifests, out.anchors)
	}
	for mKey, manifest := range manifestKeys {
		obj, ok := out.byKey[manifest.ObjectKey]
		if !ok {
			t.Fatalf("manifest data object missing")
		}
		if int64(len(obj)) != manifest.ObjectBytes || sha256HexOf(obj) != manifest.ObjectSHA256 {
			t.Fatalf("manifest object bytes/sha mismatch")
		}
		// Matching anchor must exist and reference this manifest.
		parsedM, err := layout.ParseKey(mKey)
		if err != nil {
			t.Fatalf("parse manifest key: %v", err)
		}
		aKey, err := layout.AnchorKey(manifest.Org, manifest.FirstSeq, manifest.LastSeq, manifest.SegmentID, parsedM.Date)
		if err != nil {
			t.Fatalf("anchor key: %v", err)
		}
		aData, ok := out.byKey[aKey]
		if !ok {
			t.Fatalf("manifest missing anchor key")
		}
		anchor, err := format.DecodeAnchor(aData, r.prefix)
		if err != nil {
			t.Fatalf("decode anchor: %v", err)
		}
		if err := anchor.MatchesManifest(manifest, r.prefix); err != nil {
			t.Fatalf("anchor does not match manifest: %v", err)
		}
	}
	for aKey, mKey := range anchorManifests {
		if _, ok := manifestKeys[mKey]; !ok {
			t.Fatalf("anchor %s references missing manifest", aKey)
		}
	}
	if state.LastSeq != head.Seq || state.LastHash != head.hashHex() {
		t.Fatalf("mirror_state checkpoint %d/%s != head %d/%s", state.LastSeq, state.LastHash, head.Seq, head.hashHex())
	}
	if state.LastManifest == "" || state.LastAnchor == "" {
		t.Fatalf("mirror_state missing last keys")
	}
	if _, ok := out.byKey[state.LastManifest]; !ok {
		t.Fatalf("mirror_state last_manifest_key not in bucket")
	}
	if _, ok := out.byKey[state.LastAnchor]; !ok {
		t.Fatalf("mirror_state last_anchor_key not in bucket")
	}
	// Check checkpoint matches newest manifest/anchor.
	var maxSeq int64
	for _, m := range manifestKeys {
		if m.LastSeq > maxSeq {
			maxSeq = m.LastSeq
		}
	}
	if maxSeq != head.Seq {
		t.Fatalf("max manifest last_seq %d != head %d", maxSeq, head.Seq)
	}
	return out
}

// ---- ClickHouse ----

const (
	clickHouseDedupDDL = `CREATE TABLE mc_events_dedup AS mc_events
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(at)
ORDER BY (org, seq)`
	clickHouseDedupInsert = `INSERT INTO mc_events_dedup
SELECT org, seq, at, type, actor, subject, writer, prev_hash, hash, body
FROM s3(mc_mirror_read, format = 'Parquet')
SETTINGS use_hive_partitioning = 0`
)

type clickHouseLoad struct {
	describe map[string]string
}

func (r *runEnv) loadClickHouse(t *testing.T, table string, rows []eventRow, replace bool) *clickHouseLoad {
	t.Helper()
	if !replace {
		ddl := `CREATE TABLE mc_events (
    org String,
    seq Int64,
    at DateTime64(6, 'UTC'),
    type LowCardinality(String),
    actor String,
    subject String,
    writer LowCardinality(String),
    prev_hash String,
    hash String,
    body String CODEC(ZSTD(3))
) ENGINE = MergeTree
PARTITION BY toYYYYMM(at)
ORDER BY (org, seq)`
		r.clickhouseQuery(ddl)
		r.clickhouseQuery(`INSERT INTO mc_events
SELECT org, seq, at, type, actor, subject, writer, prev_hash, hash, body
FROM s3(mc_mirror_read, format = 'Parquet')
SETTINGS use_hive_partitioning = 0`)
	}
	return &clickHouseLoad{describe: r.describeClickHouse(t, table)}
}

func (r *runEnv) describeClickHouse(t *testing.T, table string) map[string]string {
	t.Helper()
	desc := r.clickhouseQuery("DESCRIBE TABLE " + table + " FORMAT TabSeparatedRaw")
	types := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(desc), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			t.Fatalf("unexpected DESCRIBE line %q", line)
		}
		types[parts[0]] = parts[1]
	}
	return types
}

func (r *runEnv) assertClickHouseMatches(t *testing.T, table string, rows []eventRow, load *clickHouseLoad, final bool) map[string]any {
	t.Helper()
	suffix := ""
	if final {
		suffix = " FINAL"
	}
	// Describe types for mc_events (dedup table inherits the same columns).
	if load != nil {
		wantTypes := map[string]string{
			"org":       "String",
			"seq":       "Int64",
			"at":        "DateTime64(6, 'UTC')",
			"type":      "LowCardinality(String)",
			"actor":     "String",
			"subject":   "String",
			"writer":    "LowCardinality(String)",
			"prev_hash": "String",
			"hash":      "String",
			"body":      "String",
		}
		for col, want := range wantTypes {
			got := strings.TrimSpace(load.describe[col])
			if got != want {
				t.Fatalf("ClickHouse column %s type = %q, want %q", col, got, want)
			}
		}
		if len(load.describe) != len(wantTypes) {
			t.Fatalf("ClickHouse column count = %d, want %d", len(load.describe), len(wantTypes))
		}
	}

	queryRows := `SELECT org, seq, toUnixTimestamp64Micro(at), type, actor, subject, writer, prev_hash, hash, hex(body) FROM ` + table + suffix + ` ORDER BY org, seq FORMAT TabSeparatedRaw`
	out := r.clickhouseQuery(queryRows)
	var chRows [][]string
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 10 {
			t.Fatalf("ClickHouse row has %d columns, want 10", len(parts))
		}
		chRows = append(chRows, parts)
	}
	if len(chRows) != len(rows) {
		t.Fatalf("ClickHouse row count = %d, want %d", len(chRows), len(rows))
	}
	for i, pg := range rows {
		ch := chRows[i]
		checks := []struct {
			col  string
			got  string
			want string
		}{
			{"org", ch[0], pg.Org},
			{"seq", ch[1], strconv.FormatInt(pg.Seq, 10)},
			{"at", ch[2], strconv.FormatInt(pg.At.UnixMicro(), 10)},
			{"type", ch[3], pg.Type},
			{"actor", ch[4], pg.Actor},
			{"subject", ch[5], pg.Subject},
			{"writer", ch[6], pg.Writer},
			{"prev_hash", ch[7], pg.prevHex()},
			{"hash", ch[8], pg.hashHex()},
			{"body", strings.ToLower(ch[9]), fmt.Sprintf("%x", pg.Body)},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Fatalf("ClickHouse %s mismatch at seq %d", c.col, pg.Seq)
			}
		}
	}

	// Aggregate counts/range/type counts.
	aggOut := r.clickhouseQuery(fmt.Sprintf(`SELECT org, count(), min(seq), max(seq) FROM %s%s GROUP BY org ORDER BY org FORMAT TabSeparatedRaw`, table, suffix))
	pgCounts := typeCounts(rows)
	var firstSeq, lastSeq int64 = rows[0].Seq, rows[len(rows)-1].Seq
	wantAgg := fmt.Sprintf("%s\t%d\t%d\t%d", r.org, len(rows), firstSeq, lastSeq)
	if strings.TrimSpace(aggOut) != wantAgg {
		t.Fatalf("ClickHouse aggregate = %q, want %q", strings.TrimSpace(aggOut), wantAgg)
	}
	typeOut := r.clickhouseQuery(fmt.Sprintf(`SELECT type, count() FROM %s%s WHERE org = '%s' GROUP BY type ORDER BY type FORMAT TabSeparatedRaw`, table, suffix, r.org))
	gotTypes := map[string]int{}
	for _, line := range strings.Split(strings.TrimRight(typeOut, "\n"), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 2 {
			t.Fatalf("unexpected type count line")
		}
		n, err := strconv.Atoi(parts[1])
		if err != nil {
			t.Fatalf("parse type count: %v", err)
		}
		gotTypes[parts[0]] = n
	}
	if fmt.Sprint(gotTypes) != fmt.Sprint(pgCounts) {
		t.Fatalf("ClickHouse type counts %v != Postgres %v", gotTypes, pgCounts)
	}

	// Chain hash and prev_hash chain queries.
	badOut := strings.TrimSpace(r.clickhouseQuery(fmt.Sprintf(`SELECT countIf(lower(hex(SHA256(concat(unhex(prev_hash), body)))) != hash) FROM %s%s`, table, suffix)))
	if badOut != "0" {
		t.Fatalf("ClickHouse chain hash bad count = %q, want 0", badOut)
	}
	prevOut := strings.TrimSpace(r.clickhouseQuery(fmt.Sprintf(`SELECT count() FROM (SELECT prev_hash, lagInFrame(hash, 1, '0000000000000000000000000000000000000000000000000000000000000000') OVER (PARTITION BY org ORDER BY seq) AS expected FROM %s%s) WHERE prev_hash != expected`, table, suffix)))
	if prevOut != "0" {
		t.Fatalf("ClickHouse prev_hash chain bad count = %q, want 0", prevOut)
	}
	headOut := strings.TrimSpace(r.clickhouseQuery(fmt.Sprintf(`SELECT hash FROM %s%s WHERE org = '%s' AND seq = (SELECT max(seq) FROM %s%s WHERE org = '%s')`, table, suffix, r.org, table, suffix, r.org)))
	head := rows[len(rows)-1]
	if headOut != head.hashHex() {
		t.Fatalf("ClickHouse head hash %q != Postgres %q", headOut, head.hashHex())
	}

	// JSONExtract payload sample: outcome/conclusion/kind fields must be
	// readable from the exact canonical body bytes.
	jsonOut := r.clickhouseQuery(fmt.Sprintf(`SELECT seq, type, JSONExtractString(body, 'payload', 'kind') AS kind, JSONExtractString(body, 'payload', 'outcome') AS outcome, JSONExtractString(body, 'payload', 'conclusion') AS conclusion FROM %s%s WHERE org = '%s' ORDER BY seq FORMAT TabSeparatedRaw`, table, suffix, r.org))
	nonEmptyJSON := 0
	outcomes := map[string]bool{}
	for _, line := range strings.Split(strings.TrimRight(jsonOut, "\n"), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 5 {
			continue
		}
		if parts[2] != "" || parts[3] != "" || parts[4] != "" {
			nonEmptyJSON++
		}
		if parts[3] != "" {
			outcomes[parts[3]] = true
		}
		if parts[4] != "" {
			outcomes[parts[4]] = true
		}
	}
	if nonEmptyJSON == 0 || !outcomes["held"] || !outcomes["approved"] || !outcomes["success"] {
		t.Fatalf("JSONExtract sample missing expected payload fields: nonEmpty=%d outcomes=%v", nonEmptyJSON, outcomes)
	}

	result := map[string]any{
		"row_count":         len(chRows),
		"per_org_count":     len(rows),
		"min_seq":           firstSeq,
		"max_seq":           lastSeq,
		"type_counts":       pgCounts,
		"columns_exact":     true,
		"chain_bad":         0,
		"prev_hash_bad":     0,
		"head_hash":         head.hashHex(),
		"json_sample_count": nonEmptyJSON,
		"json_outcomes":     sortedKeys(outcomes),
		"describe":          load.describeOrNil(),
	}
	return result
}

func (l *clickHouseLoad) describeOrNil() map[string]string {
	if l == nil {
		return nil
	}
	return l.describe
}

func typeCounts(rows []eventRow) map[string]int {
	out := map[string]int{}
	for _, e := range rows {
		out[e.Type]++
	}
	return out
}

func errorStatus(err error) int {
	var se *s3.Error
	if errors.As(err, &se) {
		return se.Status
	}
	return 0
}

func errorCode(err error) string {
	var se *s3.Error
	if errors.As(err, &se) {
		return se.Code
	}
	return ""
}

// Keep verify imported for compile-time assertion that the e2e depends on the
// production prerequisite checker.
var _ = verify.CheckBucketPrerequisites
