// Package mcp serves the Merge Checkers MCP endpoint (/mcp) over the
// streamable HTTP transport and defines the MCP tool registry, bearer
// authentication middleware and bounded small/detail result formatters.
//
// Every tool maps one-to-one to an existing /v1 API operation and calls the
// same api.Service method (one door). The endpoint accepts bearer API tokens
// only (read or read+propose), never a browser session cookie, and exposes no
// release, approve, enroll, key or settings tool.
package mcp
