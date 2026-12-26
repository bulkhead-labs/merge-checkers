// Command specslice builds the pruned GitHub REST API description slice used
// by ghfake's route and response tests. It runs offline against a full copy of
// github/rest-api-description and is never run by make check.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

// operations is frozen with the route table in internal/ghfake/router.go.
var operations = []string{
	// Implemented routes.
	"apps/get-authenticated",
	"apps/list-installations",
	"apps/get-installation",
	"apps/create-installation-access-token",
	"apps/get-repo-installation",
	"apps/get-org-installation",
	"apps/list-repos-accessible-to-installation",
	"apps/delete-token",
	"apps/create-from-manifest",
	"apps/get-webhook-config-for-app",
	"apps/update-webhook-config-for-app",
	"orgs/get",
	"orgs/list-app-installations",
	"repos/list-for-org",
	"repos/create-in-org",
	"repos/get",
	"repos/list-activities",
	"users/get-authenticated",
	"repos/get-branch",
	"git/get-ref",
	"git/get-tree",
	"git/get-blob",
	"git/create-ref",
	"git/update-ref",
	"git/delete-ref",
	"repos/get-commit",
	"repos/get-content",
	"repos/compare-commits",
	"pulls/create",
	"pulls/list",
	"pulls/get",
	"pulls/update",
	"pulls/list-files",
	"pulls/list-commits",
	"checks/create",
	"checks/update",
	"checks/get",
	"checks/list-for-ref",

	// Registered 501 stubs for #13 and later.
	"pulls/merge",
	"pulls/list-reviews",
	"pulls/create-review",
	"pulls/get-review",
	"pulls/update-review",
	"pulls/submit-review",
	"repos/get-repo-rulesets",
	"repos/create-repo-ruleset",
	"repos/get-repo-ruleset",
	"repos/update-repo-ruleset",
	"repos/delete-repo-ruleset",
	"repos/get-org-rulesets",
	"repos/create-org-ruleset",
	"repos/get-org-ruleset",
	"repos/update-org-ruleset",
	"repos/delete-org-ruleset",
	"repos/get-branch-rules",
	"repos/get-branch-protection",
	"repos/update-branch-protection",
	"repos/delete-branch-protection",
	"repos/list-webhooks",
	"repos/create-webhook",
	"repos/get-webhook",
	"repos/update-webhook",
	"repos/delete-webhook",
	"repos/list-webhook-deliveries",
	"repos/get-webhook-delivery",
	"repos/redeliver-webhook-delivery",
	"orgs/list-webhooks",
	"orgs/create-webhook",
	"orgs/get-webhook",
	"orgs/update-webhook",
	"orgs/delete-webhook",
	"checks/list-suites-for-ref",
	"checks/get-suite",
	"checks/create-suite",
	"checks/list-for-suite",
	"checks/rerequest-suite",
	"orgs/list-members",
	"orgs/check-membership-for-user",
	"teams/list",
	"teams/get-by-name",
	"teams/list-members-in-org",
	"actions/get-github-actions-permissions-organization",
	"actions/set-github-actions-permissions-organization",
	"actions/get-github-actions-permissions-repository",
	"actions/set-github-actions-permissions-repository",
	"repos/create-or-update-file-contents",
}

func main() {
	in := flag.String("in", "", "full GitHub REST API OpenAPI description (JSON)")
	out := flag.String("out", "", "pruned slice to write (JSON)")
	flag.Parse()
	if *in == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: specslice -in api.github.com.json -out slice.json")
		os.Exit(2)
	}
	if err := run(*in, *out); err != nil {
		fmt.Fprintf(os.Stderr, "specslice: %v\n", err)
		os.Exit(1)
	}
}

func run(inPath, outPath string) error {
	data, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	var full map[string]any
	if err := json.Unmarshal(data, &full); err != nil {
		return fmt.Errorf("parse %s: %w", inPath, err)
	}
	paths, ok := full["paths"].(map[string]any)
	if !ok {
		return fmt.Errorf("%s has no paths object", inPath)
	}
	want := make(map[string]bool, len(operations))
	for _, op := range operations {
		want[op] = true
	}
	found := make(map[string]bool, len(operations))

	outPaths := map[string]any{}
	for p, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		kept := map[string]any{}
		matched := false
		for method, rawOp := range item {
			op, isOp := rawOp.(map[string]any)
			if !isOp {
				continue
			}
			id, _ := op["operationId"].(string)
			if id == "" || !want[id] {
				continue
			}
			kept[method] = op
			found[id] = true
			matched = true
		}
		if !matched {
			continue
		}
		if params, ok := item["parameters"]; ok {
			kept["parameters"] = params
		}
		outPaths[p] = kept
	}

	var missing []string
	for _, op := range operations {
		if !found[op] {
			missing = append(missing, op)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("operations not found in description: %s", strings.Join(missing, ", "))
	}

	components, _ := full["components"].(map[string]any)
	outComponents := map[string]any{}
	queue := []string{}
	collectRefs(outPaths, &queue)
	seen := map[string]bool{}
	for len(queue) > 0 {
		ref := queue[0]
		queue = queue[1:]
		if seen[ref] {
			continue
		}
		seen[ref] = true
		const prefix = "#/components/"
		if !strings.HasPrefix(ref, prefix) {
			if strings.HasPrefix(ref, "#/") {
				return fmt.Errorf("unsupported local ref %q", ref)
			}
			continue
		}
		rest := strings.TrimPrefix(ref, prefix)
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) != 2 {
			return fmt.Errorf("bad component ref %q", ref)
		}
		kind, name := parts[0], unescapePointer(parts[1])
		kindMap, ok := components[kind].(map[string]any)
		if !ok {
			return fmt.Errorf("component kind %q missing for %q", kind, ref)
		}
		target, ok := kindMap[name]
		if !ok {
			return fmt.Errorf("component %q missing for %q", kind+"/"+name, ref)
		}
		outKind, _ := outComponents[kind].(map[string]any)
		if outKind == nil {
			outKind = map[string]any{}
			outComponents[kind] = outKind
		}
		outKind[name] = target
		collectRefs(target, &queue)
	}

	info, _ := full["info"].(map[string]any)
	slice := map[string]any{
		"openapi": full["openapi"],
		"info": map[string]any{
			"title":   "GitHub REST API description slice for ghfake",
			"version": info["version"],
			"description": "Pruned from github/rest-api-description for ghfake's route table. " +
				"Generated by internal/ghfake/specslice; do not edit by hand.",
		},
		"paths":      outPaths,
		"components": outComponents,
	}
	if servers, ok := full["servers"]; ok {
		slice["servers"] = servers
	}

	encoded, err := json.MarshalIndent(slice, "", " ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return os.WriteFile(outPath, encoded, 0o644)
}

func unescapePointer(s string) string {
	s = strings.ReplaceAll(s, "~1", "/")
	return strings.ReplaceAll(s, "~0", "~")
}

func collectRefs(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if k == "$ref" {
				if ref, ok := child.(string); ok {
					*out = append(*out, ref)
				}
				continue
			}
			collectRefs(child, out)
		}
	case []any:
		for _, child := range x {
			collectRefs(child, out)
		}
	}
}
