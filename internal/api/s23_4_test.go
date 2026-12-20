package api_test

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

type specOperation struct {
	OperationID    string                `yaml:"operationId"`
	Security       []map[string][]string `yaml:"security"`
	FreshAssertion bool                  `yaml:"x-mc-fresh-assertion"`
	ErrorCodes     []string              `yaml:"x-mc-error-codes"`
}

type specDocument struct {
	Servers []struct {
		URL string `yaml:"url"`
	} `yaml:"servers"`
	Paths map[string]map[string]specOperation `yaml:"paths"`
}

func loadSpec(t *testing.T) specDocument {
	t.Helper()
	data, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}
	var doc specDocument
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}
	if len(doc.Servers) != 1 || strings.TrimSuffix(doc.Servers[0].URL, "/") == "" {
		t.Fatalf("unexpected servers: %+v", doc.Servers)
	}
	return doc
}

func TestS_23_4_OperationScopesMatchSpecAndGeneratedInterface(t *testing.T) {
	doc := loadSpec(t)
	base := strings.TrimSuffix(doc.Servers[0].URL, "/")

	type specOp struct {
		method, path string
		op           specOperation
	}
	byID := map[string]specOp{}
	for path, item := range doc.Paths {
		for method, op := range item {
			if method != "get" && method != "post" && method != "put" && method != "patch" && method != "delete" {
				continue
			}
			byID[op.OperationID] = specOp{
				method: strings.ToUpper(method),
				path:   base + path,
				op:     op,
			}
		}
	}

	iface := reflect.TypeOf((*apigen.ServerInterface)(nil)).Elem()
	table := api.OperationScopes()
	if len(table) != iface.NumMethod() {
		t.Fatalf("operationScopes has %d entries, ServerInterface has %d methods", len(table), iface.NumMethod())
	}
	for i := 0; i < iface.NumMethod(); i++ {
		name := iface.Method(i).Name
		op, ok := table[name]
		if !ok {
			t.Errorf("ServerInterface method %s has no operationScopes entry", name)
			continue
		}
		got, ok := byID[op.ID]
		if !ok {
			t.Errorf("operationScopes[%s] names unknown operation id %q", name, op.ID)
			continue
		}
		if got.method != op.Method || got.path != op.Path {
			t.Errorf("%s route = %s %s, spec has %s %s", name, op.Method, op.Path, got.method, got.path)
		}
		var (
			bearerScopes []string
			hasSession   bool
		)
		for _, sec := range got.op.Security {
			if scopes, ok := sec["bearer"]; ok {
				bearerScopes = append(bearerScopes, scopes...)
			}
			if _, ok := sec["session"]; ok {
				hasSession = true
			}
		}
		wantBearer := len(bearerScopes) == 1
		if op.AllowsBearer() != wantBearer {
			t.Errorf("%s spec bearer = %v, table bearer scope = %q", name, wantBearer, op.BearerScope)
		}
		if wantBearer && bearerScopes[0] != string(op.BearerScope) {
			t.Errorf("%s spec bearer scope = %q, table = %q", name, bearerScopes[0], op.BearerScope)
		}
		if hasSession != op.Session {
			t.Errorf("%s spec session = %v, table session = %v", name, hasSession, op.Session)
		}
		if got.op.FreshAssertion != op.FreshAssertion {
			t.Errorf("%s spec x-mc-fresh-assertion = %v, table = %v", name, got.op.FreshAssertion, op.FreshAssertion)
		}
		if len(got.op.ErrorCodes) == 0 {
			t.Errorf("%s has no x-mc-error-codes", name)
		}
	}
	if len(byID) != len(table) {
		t.Errorf("spec has %d operations, table has %d", len(byID), len(table))
	}
}

func TestS_23_4_EveryServiceMethodRequiresPrincipal(t *testing.T) {
	svc := &api.Service{}
	rt := reflect.TypeOf(svc)
	principalType := reflect.TypeOf(api.Principal{})
	ctxType := reflect.TypeOf((*context.Context)(nil)).Elem()
	errorType := reflect.TypeOf((*error)(nil)).Elem()
	if rt.NumMethod() == 0 {
		t.Fatal("Service has no exported methods; one-door reflection test would be vacuous")
	}
	for i := 0; i < rt.NumMethod(); i++ {
		m := rt.Method(i)
		mt := m.Type
		args := make([]reflect.Value, mt.NumIn())
		args[0] = reflect.ValueOf(svc)
		hasPrincipal := false
		for j := 1; j < mt.NumIn(); j++ {
			pt := mt.In(j)
			if pt == principalType {
				hasPrincipal = true
				args[j] = reflect.Zero(pt)
				continue
			}
			if pt == ctxType {
				args[j] = reflect.ValueOf(context.Background())
				continue
			}
			args[j] = reflect.Zero(pt)
		}
		if !hasPrincipal {
			t.Errorf("Service.%s does not take a Principal", m.Name)
			continue
		}
		if mt.NumOut() == 0 || !mt.Out(mt.NumOut()-1).Implements(errorType) {
			t.Errorf("Service.%s does not return an error", m.Name)
			continue
		}
		outs := m.Func.Call(args)
		errVal := outs[len(outs)-1]
		if errVal.IsNil() {
			t.Errorf("Service.%s accepted zero Principal", m.Name)
			continue
		}
		if err, ok := errVal.Interface().(error); !ok || !errors.Is(err, api.ErrUnauthenticated) {
			t.Errorf("Service.%s with zero Principal = %v, want ErrUnauthenticated", m.Name, errVal.Interface())
		}
	}
}
