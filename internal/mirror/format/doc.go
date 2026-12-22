// Package format implements the mc-event-mirror-v1 data, manifest, anchor and
// object-key format from docs/spec/event-log-mirror.md.
//
// It is a pure library: no database, network, filesystem, CLI or log access.
// The package is the shared format layer for the optional M4 mirror exporter
// (#113) and the host-side verifier (#114). All decoders are fail-closed and
// treat their input as hostile: footer/page sizes and JSON inputs are capped
// before large allocations, the footer and every page are pre-scanned with
// bounded allocation-safe Thrift parsers before the Parquet library decodes
// metadata or page bodies, only canonical DATA_PAGE_V2 + PLAIN pages are
// accepted, schema/compression/metadata are checked exactly, and every row's
// chain, canonical body and copied columns are re-verified.
// Error text never includes event bodies, payload fields, manifest/anchor
// string values or secrets; errors carry only kind, operation, field, sequence
// and length/hex metadata.
//
// Sentinel-to-verify mapping for #114 (mc audit verify --mirror):
//
//   - ErrManifestInvalid (including the manifest size cap) ->
//     mirror_manifest_invalid
//   - ErrAnchorInvalid (including the anchor size cap) -> mirror_anchor_invalid
//   - ErrUnsupportedVersion, ErrSchema, ErrFooterMetadata, ErrCompression,
//     ErrInvalidParquet, ErrTruncated, ErrLimits, ErrEmptySegment ->
//     mirror_object_invalid
//   - ErrBodyInvalid, ErrRowColumns -> mirror_body_invalid
//   - ErrChain -> mirror_chain_mismatch
//   - ErrInvalidArgument -> usage/internal error, not a verification reason
//
// Object size/SHA-256 mismatches against the manifest (mirror_object_hash_mismatch
// and mirror_missing_object) are checked by #114 before OpenSegment because the
// format package sees bytes, not object keys/storage.
package format
