// Package api holds the OpenAPI contract and the package that serves it.
package api

import _ "embed"

// Spec is the OpenAPI 3.1 document in openapi.yaml.
//
//go:embed openapi.yaml
var Spec []byte
