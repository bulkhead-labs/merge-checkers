# GitHub OpenAPI description slice

`slice.json` is the pruned slice of GitHub's published REST API description
covering exactly the `operationId`s in `internal/ghfake/router.go`: the M1
routes ghfake implements plus the explicitly registered 501 stubs, including
the git ref create/update/delete and App webhook config operations added by
#13, the git tree/blob operations added by #15, and the App token revocation
operation (`apps/delete-token`) added by #50, `repos/get-branch-rules` added by
#128, the App manifest conversion operation (`apps/create-from-manifest`,
unauthenticated) added by #130, the repository activity route
(`repos/list-activities`) added by #205, and the organization App installation
listing route (`orgs/list-app-installations`) added by #238. It is committed so
`make check` never needs the network.

## Provenance

- Source repository: [github/rest-api-description](https://github.com/github/rest-api-description), MIT licence.
- Upstream licence: [`LICENSE.md`](LICENSE.md), copied verbatim from the source repository at the pinned commit.
- Source file: `descriptions-next/api.github.com/api.github.com.json` (OpenAPI 3.1.0; its info version is `1.1.4`).
- Source commit: `d8b85842374ccd9fcb57bcaddae461ed98274794` (2026-12-18).
- Source file sha256: `483e5c5275b0c0481c6ff739ecca8688eba4201b2d7f657c1ffe0bd01a6c8215`.
- Source URL: <https://raw.githubusercontent.com/github/rest-api-description/d8b85842374ccd9fcb57bcaddae461ed98274794/descriptions-next/api.github.com/api.github.com.json>.
- Slice sha256: `15ded7c9a1b58899caae662c6d38d1d9d8e008e5b3a5921712c4a46b6e304342`
  (PR #251 round 3 locally added the `organization_rulesets` read/write
  property to the `app-permissions` schema, which GitHub accepts for App
  manifests and returns on installation/App responses even though the
  published description at the pinned commit omits it; the previous #238
  slice sha256 was
  `da661bde00ffe522c1e3d55d5b86ae1910fe7920e017a0a9f16f529236612aec`;
  the earlier #205 slice sha256 was
  `ff4ec0bf020843e11b4e71e4a8b2fbcd899fba13c797ab9a2021fb2790b663ee`;
  the earlier #130 slice sha256 was
  `146fbdb7b683cf79123a2f78a637bdacf08225f75bdd476928855571ee62fd85`; the
  earlier #128 slice sha256 was `35d81819d08c8f2fc2abc68c398166cb2192933db728ff7079e4102d86bdce46`).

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
