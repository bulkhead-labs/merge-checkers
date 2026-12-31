package repotest

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

type s307SampleEvent struct {
	Type    string          `json:"type"`
	Subject string          `json:"subject"`
	Payload json.RawMessage `json:"payload"`
}

func s307StrictType(typ string) any {
	switch typ {
	case facts.TypePolicyVersion:
		return &facts.PolicyVersion{}
	case facts.TypePRSnapshot:
		return &facts.PRSnapshot{}
	case facts.TypePRInput:
		return &facts.PRInput{}
	case facts.TypeDecisionOpened:
		return &facts.DecisionOpened{}
	case facts.TypeRunRecorded:
		return &facts.RunRecorded{}
	case facts.TypeVerdictRecorded:
		return &engine.Verdict{}
	case facts.TypeDecisionRecorded:
		return &facts.DecisionRecorded{}
	case facts.TypeReleaseRequested:
		return &facts.ReleaseRequested{}
	case facts.TypeReleaseRecorded:
		return &facts.ReleaseRecorded{}
	case facts.TypeDenyRecorded:
		return &facts.DenyRecorded{}
	case facts.TypeSignerPosting:
		return &facts.PostingFact{}
	case facts.TypeSignerSettled:
		return &facts.SettledFact{}
	case facts.TypeAPITokenIssued:
		return &facts.APITokenIssued{}
	case facts.TypeAPITokenRevoked:
		return &facts.APITokenRevoked{}
	case facts.TypeProposalCreated:
		return &facts.ProposalCreated{}
	case facts.TypeProposalApproved:
		return &facts.ProposalApproved{}
	case facts.TypeProposalApplied:
		return &facts.ProposalApplied{}
	case facts.TypeProposalSuperseded:
		return &facts.ProposalSuperseded{}
	case facts.TypeProposalRejected:
		return &facts.ProposalRejected{}
	case facts.TypeGateRPConfigured:
		return &facts.GateRPConfigured{}
	case facts.TypePersonAdded:
		return &facts.PersonAdded{}
	case facts.TypePersonGitHubLinked:
		return &facts.PersonGitHubLinked{}
	case facts.TypeCredentialEnrolled:
		return &facts.CredentialEnrolled{}
	case facts.TypeCredentialRevoked:
		return &facts.CredentialRevoked{}
	case facts.TypeCredentialAsserted:
		return &facts.CredentialAsserted{}
	case facts.TypeCredentialCounterRegression:
		return &facts.CredentialCounterRegression{}
	case facts.TypeSessionStarted:
		return &facts.SessionStarted{}
	case facts.TypeSessionEnded:
		return &facts.SessionEnded{}
	case facts.TypePersonRolesSet:
		return &facts.PersonRolesSet{}
	case facts.TypePersonRemoved:
		return &facts.PersonRemoved{}
	case facts.TypeRepoIdentified:
		return &facts.RepoIdentified{}
	default:
		return nil
	}
}

func s307DecodeStrict(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	return nil
}

func s307EqualJSON(a, b []byte) (bool, error) {
	var left, right any
	if err := json.Unmarshal(a, &left); err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, &right); err != nil {
		return false, err
	}
	return reflect.DeepEqual(left, right), nil
}

// S-307-2a: every event type the gate writes is in facts, every Draft uses a
// facts.Type* constant, InsertEvent stays in events/append.go, and the web
// sample file holds exactly those types with payloads that strictly decode and
// round-trip through their Go structs.
func TestS_307_2_AuditEventTypes(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	root := repoRoot(t)
	fset := token.NewFileSet()

	type parsedFile struct {
		rel  string
		file *ast.File
	}
	var parsed []parsedFile
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".mc", "bin", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		file, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", rel, perr)
		}
		parsed = append(parsed, parsedFile{rel: rel, file: file})
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}

	// First pass: collect every facts.Type* string constant so a draft in a
	// package that sorts before internal/facts is checked against the full set.
	factsTypeNames := map[string]bool{}
	factsTypeValues := map[string]bool{}
	for _, pf := range parsed {
		if !strings.HasPrefix(pf.rel, "internal/facts/") {
			continue
		}
		for _, decl := range pf.file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				valueSpec, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range valueSpec.Names {
					if !strings.HasPrefix(name.Name, "Type") || i >= len(valueSpec.Values) {
						continue
					}
					lit, ok := valueSpec.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					value, uerr := strconv.Unquote(lit.Value)
					if uerr != nil {
						t.Errorf("%s: Type constant %s: %v", pf.rel, name.Name, uerr)
						continue
					}
					factsTypeNames[name.Name] = true
					factsTypeValues[value] = true
				}
			}
		}
	}

	var draftProblems []string
	var insertProblems []string
	for _, pf := range parsed {
		rel := pf.rel
		file := pf.file
		imports := map[string]string{}
		for _, spec := range file.Imports {
			importPath, uerr := strconv.Unquote(spec.Path.Value)
			if uerr != nil {
				continue
			}
			alias := importPath[strings.LastIndex(importPath, "/")+1:]
			if spec.Name != nil {
				alias = spec.Name.Name
			}
			if alias == "_" || alias == "." {
				continue
			}
			imports[alias] = importPath
		}
		factsAliases := map[string]bool{}
		eventsAliases := map[string]bool{}
		for alias, importPath := range imports {
			if importPath == module+"internal/facts" {
				factsAliases[alias] = true
			}
			if importPath == module+"internal/events" {
				eventsAliases[alias] = true
			}
		}

		isDraftSelector := func(expr ast.Expr) bool {
			sel, ok := expr.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Draft" {
				return false
			}
			ident, ok := sel.X.(*ast.Ident)
			return ok && eventsAliases[ident.Name]
		}
		isDraftType := func(expr ast.Expr) bool {
			if star, ok := expr.(*ast.StarExpr); ok {
				return isDraftSelector(star.X)
			}
			return isDraftSelector(expr)
		}
		checkDraftType := func(lit *ast.CompositeLit, typeExpr ast.Expr) {
			pos := fset.Position(lit.Pos())
			valid := false
			if sel, ok := typeExpr.(*ast.SelectorExpr); ok {
				if ident, ok := sel.X.(*ast.Ident); ok && factsAliases[ident.Name] && factsTypeNames[sel.Sel.Name] {
					valid = true
				}
			}
			if !valid {
				draftProblems = append(draftProblems, pos.String()+": events.Draft uses a Type that is not a facts.Type* constant")
			}
		}
		checkDraft := func(lit *ast.CompositeLit) {
			var typeExpr ast.Expr
			keyed := true
			for _, elt := range lit.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					keyed = false
					break
				}
				if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Type" {
					typeExpr = kv.Value
				}
			}
			if !keyed && len(lit.Elts) > 0 {
				// Unkeyed Draft literal: Type is the first field.
				typeExpr = lit.Elts[0]
			}
			if typeExpr == nil {
				if len(lit.Elts) > 0 {
					pos := fset.Position(lit.Pos())
					draftProblems = append(draftProblems, pos.String()+": events.Draft literal has no Type")
				}
				return
			}
			checkDraftType(lit, typeExpr)
		}
		checkElementDraft := func(elt ast.Expr) {
			if elemLit, ok := elt.(*ast.CompositeLit); ok && elemLit.Type == nil {
				checkDraft(elemLit)
			}
		}

		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if ok {
				switch fun := call.Fun.(type) {
				case *ast.SelectorExpr:
					if fun.Sel.Name == "InsertEvent" && rel != "internal/events/append.go" {
						insertProblems = append(insertProblems, fset.Position(call.Pos()).String()+": InsertEvent called outside internal/events/append.go")
					}
				case *ast.Ident:
					if fun.Name == "InsertEvent" && rel != "internal/events/append.go" {
						insertProblems = append(insertProblems, fset.Position(call.Pos()).String()+": InsertEvent called outside internal/events/append.go")
					}
				}
			}
			lit, ok := node.(*ast.CompositeLit)
			if !ok || lit.Type == nil {
				return true
			}
			if isDraftType(lit.Type) {
				checkDraft(lit)
				return true
			}
			switch typ := lit.Type.(type) {
			case *ast.ArrayType:
				if isDraftType(typ.Elt) {
					for _, elt := range lit.Elts {
						checkElementDraft(elt)
					}
				}
			case *ast.MapType:
				if isDraftType(typ.Value) {
					for _, elt := range lit.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok {
							checkElementDraft(kv.Value)
						}
					}
				}
			}
			return true
		})
	}

	if len(factsTypeValues) < 28 {
		t.Errorf("facts.Type* string constants = %d, want at least 28", len(factsTypeValues))
	}
	for _, problem := range draftProblems {
		t.Error(problem)
	}
	for _, problem := range insertProblems {
		t.Error(problem)
	}
	if t.Failed() {
		return
	}

	raw, err := os.ReadFile(filepath.Join(root, "web", "src", "lib", "testdata", "auditEvents.json"))
	if err != nil {
		t.Fatalf("read auditEvents.json: %v", err)
	}
	var samples []s307SampleEvent
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&samples); err != nil {
		t.Fatalf("decode auditEvents.json: %v", err)
	}
	seen := map[string]bool{}
	for _, sample := range samples {
		if sample.Type == "" || sample.Subject == "" || len(sample.Payload) == 0 {
			t.Errorf("sample event %q needs type, subject and payload", sample.Type)
			continue
		}
		if seen[sample.Type] {
			t.Errorf("auditEvents.json has more than one %s sample", sample.Type)
			continue
		}
		seen[sample.Type] = true
		if !factsTypeValues[sample.Type] {
			t.Errorf("auditEvents.json has %s, which is not a facts.Type* constant", sample.Type)
			continue
		}
		out := s307StrictType(sample.Type)
		if out == nil {
			t.Errorf("no Go payload struct mapped for %s", sample.Type)
			continue
		}
		if err := s307DecodeStrict(sample.Payload, out); err != nil {
			t.Errorf("%s sample payload does not strictly decode: %v", sample.Type, err)
			continue
		}
		encoded, err := json.Marshal(out)
		if err != nil {
			t.Errorf("%s sample payload does not encode: %v", sample.Type, err)
			continue
		}
		equal, err := s307EqualJSON(sample.Payload, encoded)
		if err != nil {
			t.Errorf("%s sample payload JSON compare: %v", sample.Type, err)
			continue
		}
		if !equal {
			t.Errorf("%s sample payload does not round-trip through %T:\n got %s", sample.Type, out, encoded)
		}
		if rec, ok := out.(*facts.ReleaseRecorded); ok {
			for i, assertion := range rec.Assertions {
				var decoded facts.ReleaseAssertion
				if err := s307DecodeStrict(assertion, &decoded); err != nil {
					t.Errorf("%s sample assertion %d does not strictly decode: %v", sample.Type, i, err)
					continue
				}
				reencoded, err := json.Marshal(decoded)
				if err != nil {
					t.Errorf("%s sample assertion %d does not encode: %v", sample.Type, i, err)
					continue
				}
				ok, err := s307EqualJSON(assertion, reencoded)
				if err != nil || !ok {
					t.Errorf("%s sample assertion %d does not round-trip through facts.ReleaseAssertion: %v", sample.Type, i, err)
				}
			}
		}
	}
	for typ := range factsTypeValues {
		if !seen[typ] {
			t.Errorf("auditEvents.json is missing a sample for %s", typ)
		}
	}
}
