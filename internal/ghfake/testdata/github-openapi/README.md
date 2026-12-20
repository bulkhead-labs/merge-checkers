# GitHub OpenAPI description slice

`slice.json` is the pruned slice of GitHub's published REST API description
covering exactly the `operationId`s in `internal/ghfake/router.go`: the M1
routes ghfake implements plus the explicitly registered 501 stubs, including
the git ref create/update/delete and App webhook config operations added by
#13, the git tree/blob operations added by #15, and the App token revocation
operation (`apps/delete-token`) added by #50. It is committed so `make check` never needs the network.

## Provenance

- Source repository: [github/rest-api-description](https://github.com/github/rest-api-description), MIT licence.
- Source file: `descriptions-next/api.github.com/api.github.com.json` (OpenAPI 3.1.0; its info version is `1.1.4`).
- Source commit: `d8b85842374ccd9fcb57bcaddae461ed98274794` (2026-12-18).
- Source file sha256: `483e5c5275b0c0481c6ff739ecca8688eba4201b2d7f657c1ffe0bd01a6c8215`.
- Source URL: <https://raw.githubusercontent.com/github/rest-api-description/d8b85842374ccd9fcb57bcaddae461ed98274794/descriptions-next/api.github.com/api.github.com.json>.
- Slice sha256: `18c85ffed1098f1fbc7c6d52c9342d0fc7371022789b4dae790d490944fb5c6e`
  (after #50 added `apps/delete-token`).

The source file is OpenAPI 3.1, so no 3.0 `nullable` conversion is needed.
The generator keeps only the route table's operations and the components they
reference, recursively.

## Command

```sh
curl -sSL https://raw.githubusercontent.com/github/rest-api-description/d8b85842374ccd9fcb57bcaddae461ed98274794/descriptions-next/api.github.com/api.github.com.json -o api.github.com.json
go run ./internal/ghfake/specslice -in api.github.com.json -out internal/ghfake/testdata/github-openapi/slice.json
```

`make check` validates ghfake's recorded success responses against this slice
(S-12-6) and never downloads the description.
