package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
)

var (
	mcpOwnerPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,39}$`)
	mcpRepoPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// decodeStrict decodes a tool's arguments object into dst, refusing unknown
// fields, duplicate keys, case-variant field aliases, non-objects and trailing
// data. Field names must match one of the exact, case-sensitive allowed keys
// (the tool's schema properties). Missing or empty arguments decode as an
// empty object (all fields optional).
func decodeStrict(raw json.RawMessage, dst any, allowedKeys ...string) error {
	fields, err := decodeObject(raw)
	if err != nil {
		return err
	}
	allowed := make(map[string]bool, len(allowedKeys))
	for _, key := range allowedKeys {
		allowed[key] = true
	}
	for key := range fields {
		if !allowed[key] {
			return invalidArgument("arguments do not match the tool schema")
		}
	}
	normalized, err := json.Marshal(fields)
	if err != nil {
		return invalidArgument("arguments do not match the tool schema")
	}
	dec := json.NewDecoder(bytes.NewReader(normalized))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return invalidArgument("arguments do not match the tool schema")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return invalidArgument("arguments must be one JSON object")
	}
	return nil
}

// decodeObject strictly decodes a JSON object into raw fields, refusing
// duplicates, non-objects and trailing data.
func decodeObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, invalidArgument("arguments must be a JSON object")
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, invalidArgument("arguments must be a JSON object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, invalidArgument("arguments must be a JSON object")
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, invalidArgument("arguments must be a JSON object")
		}
		if _, dup := out[key]; dup {
			return nil, invalidArgument("arguments contain a duplicate field")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, invalidArgument("arguments must be a JSON object")
		}
		out[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, invalidArgument("arguments must be a JSON object")
	}
	if dec.More() {
		return nil, invalidArgument("arguments must be one JSON object")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, invalidArgument("arguments must be one JSON object")
	}
	return out, nil
}

func withinLimit(v any) bool {
	data, err := json.Marshal(v)
	return err == nil && len(data) <= MaxToolResultBytes
}

// ---- list_prs ----

type listPRsArgs struct {
	Status *string `json:"status"`
	Repo   *string `json:"repo"`
	Cursor *string `json:"cursor"`
	Limit  *int    `json:"limit"`
	Detail *bool   `json:"detail"`
}

type prItemSmall struct {
	Owner       string `json:"owner"`
	Repo        string `json:"repo"`
	Number      int64  `json:"number"`
	DecisionID  string `json:"decision_id"`
	Status      string `json:"status"`
	Class       string `json:"class"`
	BaseRef     string `json:"base_ref"`
	Complete    bool   `json:"complete"`
	Valid       bool   `json:"valid"`
	OpenedSeq   int64  `json:"opened_seq"`
	RecordedSeq *int64 `json:"recorded_seq"`
	DenyState   string `json:"deny_state"`
}

type prListSmall struct {
	Items      []prItemSmall `json:"items"`
	NextCursor *string       `json:"next_cursor"`
	Truncated  bool          `json:"truncated,omitempty"`
}

func prListSmallFrom(list apigen.PRList, truncated bool) prListSmall {
	items := make([]prItemSmall, 0, len(list.Items))
	for _, item := range list.Items {
		items = append(items, prItemSmall{
			Owner:       item.Owner,
			Repo:        item.Repo,
			Number:      item.Number,
			DecisionID:  item.Decision.DecisionId,
			Status:      string(item.Decision.Status),
			Class:       string(item.Decision.Class),
			BaseRef:     item.Decision.BaseRef,
			Complete:    item.Decision.Complete,
			Valid:       item.Decision.Valid,
			OpenedSeq:   item.Decision.OpenedSeq,
			RecordedSeq: item.Decision.RecordedSeq,
			DenyState:   string(item.Decision.DenyState),
		})
	}
	return prListSmall{Items: items, NextCursor: list.NextCursor, Truncated: truncated}
}

func runListPRs(ctx context.Context, svc *api.Service, p api.Principal, raw json.RawMessage) (any, error) {
	var args listPRsArgs
	if err := decodeStrict(raw, &args, "status", "repo", "cursor", "limit", "detail"); err != nil {
		return nil, err
	}
	params := api.ListPRsParams{Limit: 50}
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > 100 {
			return nil, invalidArgument("limit must be between 1 and 100")
		}
		params.Limit = *args.Limit
	}
	if args.Status != nil {
		switch *args.Status {
		case "deciding", "held", "pending", "approved":
			params.Status = *args.Status
		default:
			return nil, invalidArgument("status must be deciding, held, pending or approved")
		}
	}
	if args.Repo != nil {
		owner, repo, ok := strings.Cut(*args.Repo, "/")
		if !ok || !mcpOwnerPattern.MatchString(owner) || !mcpRepoPattern.MatchString(repo) {
			return nil, invalidArgument("repo must be owner/name")
		}
		if !strings.EqualFold(owner, p.Org) {
			return nil, api.ErrNotFound
		}
		params.Repo = repo
	}
	if args.Cursor != nil {
		params.Cursor = *args.Cursor
	}
	list, err := svc.ListPRs(ctx, p, params)
	if err != nil {
		return nil, err
	}
	detail := args.Detail != nil && *args.Detail
	if detail {
		if withinLimit(list) {
			return list, nil
		}
		return prListSmallFrom(list, true), nil
	}
	small := prListSmallFrom(list, false)
	if withinLimit(small) {
		return small, nil
	}
	return nil, &codedError{code: problemCodeInternal, message: "tool result exceeded the output bound"}
}

// ---- get_decision ----

type getDecisionArgs struct {
	DecisionID string `json:"decision_id"`
	Detail     *bool  `json:"detail"`
}

type decisionSmall struct {
	DecisionID  string             `json:"decision_id"`
	Repo        string             `json:"repo"`
	Number      int64              `json:"number"`
	Status      string             `json:"status"`
	Class       string             `json:"class"`
	BaseRef     string             `json:"base_ref"`
	Complete    bool               `json:"complete"`
	Valid       bool               `json:"valid"`
	Passes      *bool              `json:"passes"`
	Settlement  *apigen.Settlement `json:"settlement"`
	OpenedSeq   int64              `json:"opened_seq"`
	RecordedSeq *int64             `json:"recorded_seq"`
	DenyState   string             `json:"deny_state"`
	Truncated   bool               `json:"truncated,omitempty"`
}

func decisionSmallFrom(d apigen.Decision, truncated bool) decisionSmall {
	return decisionSmall{
		DecisionID:  d.DecisionId,
		Repo:        d.Repo,
		Number:      d.Number,
		Status:      string(d.Status),
		Class:       string(d.Class),
		BaseRef:     d.BaseRef,
		Complete:    d.Complete,
		Valid:       d.Valid,
		Passes:      d.Passes,
		Settlement:  d.Settlement,
		OpenedSeq:   d.OpenedSeq,
		RecordedSeq: d.RecordedSeq,
		DenyState:   string(d.Denies.State),
		Truncated:   truncated,
	}
}

func runGetDecision(ctx context.Context, svc *api.Service, p api.Principal, raw json.RawMessage) (any, error) {
	var args getDecisionArgs
	if err := decodeStrict(raw, &args, "decision_id", "detail"); err != nil {
		return nil, err
	}
	if args.DecisionID == "" {
		return nil, invalidArgument("decision_id is required")
	}
	decision, err := svc.GetDecision(ctx, p, args.DecisionID)
	if err != nil {
		return nil, err
	}
	if args.Detail != nil && *args.Detail {
		if withinLimit(decision) {
			return decision, nil
		}
		return decisionSmallFrom(decision, true), nil
	}
	return decisionSmallFrom(decision, false), nil
}

// ---- list_events ----

type listEventsArgs struct {
	After  *int64 `json:"after"`
	Limit  *int   `json:"limit"`
	Detail *bool  `json:"detail"`
}

type eventSmall struct {
	Seq     int64  `json:"seq"`
	At      string `json:"at"`
	Type    string `json:"type"`
	Actor   string `json:"actor"`
	Subject string `json:"subject"`
	Writer  string `json:"writer"`
}

type eventsSmall struct {
	Events    []eventSmall `json:"events"`
	NextAfter int64        `json:"next_after"`
	Head      int64        `json:"head"`
	More      bool         `json:"more"`
	Truncated bool         `json:"truncated,omitempty"`
}

type eventsPageDetail struct {
	apigen.EventsPage
	Truncated bool `json:"truncated,omitempty"`
}

func eventsSmallFrom(page apigen.EventsPage, truncated bool) eventsSmall {
	events := make([]eventSmall, 0, len(page.Events))
	for _, ev := range page.Events {
		events = append(events, eventSmall{
			Seq:     ev.Seq,
			At:      ev.At,
			Type:    ev.Type,
			Actor:   ev.Actor,
			Subject: ev.Subject,
			Writer:  ev.Writer,
		})
	}
	return eventsSmall{
		Events:    events,
		NextAfter: page.NextAfter,
		Head:      page.Head,
		More:      page.More,
		Truncated: truncated,
	}
}

// trimEventsPage keeps the first n events and recomputes next_after/more so a
// client can continue paging without gaps or duplicates.
func trimEventsPage(page apigen.EventsPage, n int) apigen.EventsPage {
	kept := page.Events[:n]
	out := apigen.EventsPage{Events: kept, NextAfter: page.NextAfter, Head: page.Head, More: true}
	if n > 0 {
		out.NextAfter = kept[n-1].Seq
		out.More = kept[n-1].Seq < page.Head
	}
	return out
}

// maxEventTextBytes bounds a single non-payload event text field when an
// event must be returned in capped form to stay inside the tool output bound.
const maxEventTextBytes = 1024

func capEventText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= maxEventTextBytes {
		return s
	}
	cut := maxEventTextBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func cappedEventSmall(ev eventSmall) eventSmall {
	return eventSmall{
		Seq:     ev.Seq,
		At:      capEventText(ev.At),
		Type:    capEventText(ev.Type),
		Actor:   capEventText(ev.Actor),
		Subject: capEventText(ev.Subject),
		Writer:  capEventText(ev.Writer),
	}
}

func cappedEventRecord(ev apigen.EventRecord) apigen.EventRecord {
	ev.At = capEventText(ev.At)
	ev.Type = capEventText(ev.Type)
	ev.Actor = capEventText(ev.Actor)
	ev.Subject = capEventText(ev.Subject)
	ev.Writer = capEventText(ev.Writer)
	ev.Org = capEventText(ev.Org)
	return ev
}

func boundEventsDetail(page apigen.EventsPage) any {
	full := eventsPageDetail{EventsPage: page}
	if withinLimit(full) {
		return full
	}
	evs := page.Events
	lo, hi := 0, len(evs)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		cand := eventsPageDetail{EventsPage: trimEventsPage(page, mid), Truncated: true}
		if withinLimit(cand) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo == 0 && len(evs) > 0 {
		// A single event is larger than the result bound. Keep its identity
		// and chain position, replace the oversized payload with a marker and
		// still advance next_after past it so paging cannot loop. If its
		// non-payload fields are oversized too, cap them so the event still
		// fits and is never skipped.
		makeOne := func(record apigen.EventRecord) apigen.EventsPage {
			record.Payload = map[string]any{"truncated": true}
			return apigen.EventsPage{
				Events:    []apigen.EventRecord{record},
				NextAfter: record.Seq,
				Head:      page.Head,
				More:      record.Seq < page.Head || page.More,
			}
		}
		one := makeOne(evs[0])
		cand := eventsPageDetail{EventsPage: one, Truncated: true}
		if withinLimit(cand) {
			return cand
		}
		one = makeOne(cappedEventRecord(evs[0]))
		cand = eventsPageDetail{EventsPage: one, Truncated: true}
		if withinLimit(cand) {
			return cand
		}
		small := eventsSmallFrom(one, true)
		small.Events[0] = cappedEventSmall(small.Events[0])
		return small
	}
	return eventsPageDetail{EventsPage: trimEventsPage(page, lo), Truncated: true}
}

func boundEventsSmall(small eventsSmall) (any, error) {
	if withinLimit(small) {
		return small, nil
	}
	evs := small.Events
	for n := len(evs) - 1; n >= 1; n-- {
		kept := evs[:n]
		cand := eventsSmall{
			Events:    kept,
			NextAfter: kept[n-1].Seq,
			Head:      small.Head,
			More:      true,
			Truncated: true,
		}
		if withinLimit(cand) {
			return cand, nil
		}
	}
	if len(evs) > 0 {
		// No whole event fits. Keep the first event's seq, paging position and
		// chain metadata with its non-payload text fields capped, so a client
		// advances past it (next_after = its seq) without skipping events or
		// looping on the same page.
		first := cappedEventSmall(evs[0])
		more := small.More || len(evs) > 1 || first.Seq < small.Head
		cand := eventsSmall{
			Events:    []eventSmall{first},
			NextAfter: first.Seq,
			Head:      small.Head,
			More:      more,
			Truncated: true,
		}
		if withinLimit(cand) {
			return cand, nil
		}
	}
	return nil, &codedError{code: problemCodeInternal, message: "tool result exceeded the output bound"}
}

func runListEvents(ctx context.Context, svc *api.Service, p api.Principal, raw json.RawMessage) (any, error) {
	var args listEventsArgs
	if err := decodeStrict(raw, &args, "after", "limit", "detail"); err != nil {
		return nil, err
	}
	var after int64
	if args.After != nil {
		if *args.After < 0 {
			return nil, invalidArgument("after must be >= 0")
		}
		after = *args.After
	}
	limit := 100
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > api.MaxPageSize {
			return nil, invalidArgument("limit must be between 1 and 500")
		}
		limit = *args.Limit
	}
	page, err := svc.ListEvents(ctx, p, after, limit)
	if err != nil {
		return nil, err
	}
	record := apigen.EventsPage{
		Events:    page.Events,
		NextAfter: page.Next,
		Head:      page.Head,
		More:      page.More,
	}
	if record.Events == nil {
		record.Events = []apigen.EventRecord{}
	}
	if args.Detail != nil && *args.Detail {
		return boundEventsDetail(record), nil
	}
	return boundEventsSmall(eventsSmallFrom(record, false))
}

// ---- get_policy ----

type getPolicyArgs struct {
	Detail *bool `json:"detail"`
}

type policySmall struct {
	PolicyHash string `json:"policy_hash"`
	PolicySeq  int64  `json:"policy_seq"`
	Truncated  bool   `json:"truncated,omitempty"`
}

func runGetPolicy(ctx context.Context, svc *api.Service, p api.Principal, raw json.RawMessage) (any, error) {
	var args getPolicyArgs
	if err := decodeStrict(raw, &args, "detail"); err != nil {
		return nil, err
	}
	view, err := svc.GetPolicy(ctx, p)
	if err != nil {
		return nil, err
	}
	small := policySmall{PolicyHash: view.PolicyHash, PolicySeq: view.PolicySeq}
	if args.Detail != nil && *args.Detail {
		if withinLimit(view) {
			return view, nil
		}
		small.Truncated = true
	}
	return small, nil
}

// ---- propose_change ----

type proposalSmall struct {
	ProposalID     string                `json:"proposal_id"`
	Status         string                `json:"status"`
	Digest         string                `json:"digest"`
	Display        string                `json:"display"`
	ApproveURL     string                `json:"approve_url"`
	BasePolicyHash string                `json:"base_policy_hash"`
	Effect         apigen.ProposalEffect `json:"effect"`
	Truncated      bool                  `json:"truncated,omitempty"`
}

func capDisplay(display string) string {
	const max = 2048
	display = strings.ToValidUTF8(display, "\uFFFD")
	if len(display) <= max {
		return display
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(display[cut]) {
		cut--
	}
	return display[:cut]
}

func proposalSmallFrom(prop apigen.Proposal, truncated bool) proposalSmall {
	return proposalSmall{
		ProposalID:     prop.ProposalId,
		Status:         string(prop.Status),
		Digest:         prop.Digest,
		Display:        capDisplay(prop.Display),
		ApproveURL:     prop.ApproveUrl,
		BasePolicyHash: prop.BasePolicyHash,
		Effect:         prop.Effect,
		Truncated:      truncated,
	}
}

func runProposeChange(ctx context.Context, svc *api.Service, p api.Principal, raw json.RawMessage) (any, error) {
	fields, err := decodeObject(raw)
	if err != nil {
		return nil, err
	}
	actionRaw, ok := fields["action"]
	if !ok {
		return nil, invalidArgument("action is required")
	}
	var action string
	if err := json.Unmarshal(actionRaw, &action); err != nil {
		return nil, invalidArgument("action must be a string")
	}
	allowed := map[string]bool{"action": true, "idempotency_key": true}
	required := []string{}
	switch action {
	case "policy.change":
		allowed["policy"] = true
		allowed["policy_hash"] = true
		required = []string{"policy"}
	case "person.add":
		allowed["github_login"] = true
		allowed["roles"] = true
		required = []string{"github_login", "roles"}
	case "key.enroll":
		allowed["person_id"] = true
		required = []string{"person_id"}
	case "key.revoke":
		allowed["credential_id"] = true
		required = []string{"credential_id"}
	default:
		return nil, invalidArgument("action must be policy.change, person.add, key.enroll or key.revoke")
	}
	for key := range fields {
		if !allowed[key] {
			return nil, invalidArgument("unexpected field for action")
		}
	}
	for _, key := range required {
		if _, ok := fields[key]; !ok {
			return nil, invalidArgument("missing required field for action")
		}
	}

	actionObj := map[string]json.RawMessage{
		"type": json.RawMessage(`"` + action + `"`),
	}
	switch action {
	case "policy.change":
		actionObj["policy"] = fields["policy"]
	case "person.add":
		actionObj["github_login"] = fields["github_login"]
		actionObj["roles"] = fields["roles"]
	case "key.enroll":
		actionObj["person_id"] = fields["person_id"]
	case "key.revoke":
		actionObj["credential_id"] = fields["credential_id"]
	}
	actionJSON, err := json.Marshal(actionObj)
	if err != nil {
		return nil, invalidArgument("invalid proposal action")
	}
	in, err := proposals.DecodeActionRequest(actionJSON)
	if err != nil {
		return nil, invalidArgument("invalid proposal action")
	}
	if rawHash, ok := fields["policy_hash"]; ok {
		var want string
		if err := json.Unmarshal(rawHash, &want); err != nil {
			return nil, invalidArgument("policy_hash must be a string")
		}
		if in.Policy == nil || engine.HashPolicy(*in.Policy) != want {
			return nil, invalidArgument("policy_hash does not match policy")
		}
	}
	idempotencyKey := ""
	if rawKey, ok := fields["idempotency_key"]; ok {
		var key string
		if err := json.Unmarshal(rawKey, &key); err != nil {
			return nil, invalidArgument("idempotency_key must be a string")
		}
		if len(key) < 1 || len(key) > 128 {
			return nil, invalidArgument("idempotency_key must be 1-128 bytes")
		}
		idempotencyKey = key
	}
	prop, _, err := svc.CreateProposal(ctx, p, in, idempotencyKey)
	if err != nil {
		return nil, err
	}
	if withinLimit(prop) {
		return prop, nil
	}
	return proposalSmallFrom(prop, true), nil
}

// ---- explain_hold ----

type explainHoldArgs struct {
	Owner  string `json:"owner"`
	Repo   string `json:"repo"`
	Number *int64 `json:"number"`
	Detail *bool  `json:"detail"`
}

type explainToolOutput struct {
	apigen.ExplainHold
	Truncated bool `json:"truncated,omitempty"`
}

func runExplainHold(ctx context.Context, svc *api.Service, p api.Principal, raw json.RawMessage) (any, error) {
	var args explainHoldArgs
	if err := decodeStrict(raw, &args, "owner", "repo", "number", "detail"); err != nil {
		return nil, err
	}
	if args.Owner == "" || args.Repo == "" {
		return nil, invalidArgument("owner and repo are required")
	}
	if args.Number == nil || *args.Number < 1 {
		return nil, invalidArgument("number must be >= 1")
	}
	detail := args.Detail != nil && *args.Detail
	out, err := svc.ExplainHold(ctx, p, api.ExplainHoldParams{
		Owner: args.Owner, Repo: args.Repo, Number: *args.Number, Detail: detail,
	})
	if err != nil {
		return nil, err
	}
	wrapped := explainToolOutput{ExplainHold: out}
	if withinLimit(wrapped) {
		return wrapped, nil
	}
	small, err := svc.ExplainHold(ctx, p, api.ExplainHoldParams{
		Owner: args.Owner, Repo: args.Repo, Number: *args.Number, Detail: false,
	})
	if err != nil {
		return nil, err
	}
	fallback := explainToolOutput{ExplainHold: small, Truncated: true}
	if !withinLimit(fallback) {
		return nil, &codedError{code: problemCodeInternal, message: "tool result exceeded the output bound"}
	}
	return fallback, nil
}

// ---- run_doctor ----

type runDoctorArgs struct {
	Repo     *string  `json:"repo"`
	Branches []string `json:"branches"`
	Detail   *bool    `json:"detail"`
}

type doctorToolSummary struct {
	Ok      int `json:"ok"`
	Finding int `json:"finding"`
	Unknown int `json:"unknown"`
	Total   int `json:"total"`
}

type doctorToolFinding struct {
	ID         string  `json:"id"`
	Scope      string  `json:"scope"`
	Target     string  `json:"target"`
	Severity   string  `json:"severity"`
	Status     string  `json:"status"`
	PersonOnly bool    `json:"person_only"`
	Fix        string  `json:"fix"`
	Evidence   *string `json:"evidence,omitempty"`
	Expected   *string `json:"expected,omitempty"`
}

type doctorToolOutput struct {
	Schema    string              `json:"schema"`
	Summary   doctorToolSummary   `json:"summary"`
	Findings  []doctorToolFinding `json:"findings"`
	Truncated bool                `json:"truncated,omitempty"`
}

func runRunDoctor(ctx context.Context, svc *api.Service, p api.Principal, raw json.RawMessage) (any, error) {
	var args runDoctorArgs
	if err := decodeStrict(raw, &args, "repo", "branches", "detail"); err != nil {
		return nil, err
	}
	if len(args.Branches) > api.MaxDoctorBranches {
		return nil, invalidArgument("branches must contain at most 50 items")
	}
	params := api.RunDoctorParams{Branches: args.Branches}
	if args.Repo != nil {
		params.Repo = *args.Repo
	}
	report, err := svc.RunDoctor(ctx, p, params)
	if err != nil {
		return nil, err
	}
	detail := args.Detail != nil && *args.Detail
	out := doctorToolOutput{
		Schema:   string(report.Schema),
		Findings: make([]doctorToolFinding, 0),
	}
	for _, f := range report.Findings {
		out.Summary.Total++
		switch f.Status {
		case "ok":
			out.Summary.Ok++
			continue
		case "finding":
			out.Summary.Finding++
		case "unknown":
			out.Summary.Unknown++
		}
		item := doctorToolFinding{
			ID: f.Id, Scope: string(f.Scope), Target: f.Target,
			Severity: string(f.Severity), Status: string(f.Status),
			PersonOnly: f.PersonOnly, Fix: f.Fix,
		}
		if detail {
			evidence := f.Evidence
			expected := f.Expected
			item.Evidence = &evidence
			item.Expected = &expected
		}
		out.Findings = append(out.Findings, item)
	}
	bounded, err := boundDoctorToolOutput(out)
	if err != nil {
		return nil, err
	}
	return bounded, nil
}

// boundDoctorToolOutput keeps the longest fitting prefix of findings so the
// result stays inside the 1 MiB bound while keeping the summary and
// deterministic order. It binary-searches the prefix length instead of
// re-marshalling the whole result for every dropped finding.
func boundDoctorToolOutput(out doctorToolOutput) (doctorToolOutput, error) {
	if withinLimit(out) {
		return out, nil
	}
	findings := out.Findings
	lo, hi := 0, len(findings)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		cand := out
		cand.Findings = findings[:mid]
		cand.Truncated = true
		if withinLimit(cand) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	out.Findings = findings[:lo]
	out.Truncated = true
	if withinLimit(out) {
		return out, nil
	}
	return doctorToolOutput{}, &codedError{code: problemCodeInternal, message: "tool result exceeded the output bound"}
}
