// Package policydiff is Merge Checkers' pure policy diff and loosening
// classifier.
//
// Compare takes two engine policies and returns deterministic, bounded change
// records. Each record is labelled loosening, tightening or neutral, carries
// the untruncated before/after byte lengths and whether those values were
// truncated, and a policy change is loosening when any record loosens. A hash
// difference with no rule-visible field change still yields a neutral record.
// Class-path comparisons use pathrule's symmetric prefix matching, enumerate
// path witnesses, close the (old, new) class transition set under component-wise
// max for multi-file PRs, and compare each check's rule protected-path coverage
// (including the legacy ci-workflow-edits fallback) so moving or removing a path
// cannot silently drop a rule's protection. Classify takes a base policy, a
// signed proposal action and (for policy.change) the proposed policy, checks
// both the signed base_policy_hash and policy_hash, and reports the overall
// effect, whether code or a model key moves to a new destination (egress), and
// whether the change waits out the governance change delay (only a loosening
// while the base policy gates at least one repo).
//
// The package is pure: it imports only internal/engine and the standard
// library, performs no I/O, reads no clock and uses no randomness or mutable
// package state. It never decides access or verdicts itself; engine.Decide
// remains the only decision function. The weights-and-thresholds rule compares
// the verdict sets each policy can pass (through a fractional-knapsack bound
// over per-class weights), never a single field in isolation.
//
// Unknown or unregistered fields fail closed: any policy difference the rules
// do not recognise becomes a loosening record, and a reflection test fails when
// engine.Policy gains a field without a rule here. The knapsack bound rounds
// towards loosening, so the classifier may over-flag a harmless change as
// loosening but never misses a loosening. Over-flagging only adds the change
// delay in the proposal clock and a warning in the diff; it never lets a
// loosening apply without the delay.
//
// Version identifies the classifier rules for callers that persist or sign a
// classification (proposal.created in #195 PR 3).
package policydiff
