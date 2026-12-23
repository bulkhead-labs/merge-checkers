// Package enforce is the pure planner behind `mc enforce`. It turns facts read
// from GitHub (rulesets, org plan, repositories and branches) into a
// deterministic plan of person-run `gh api` ruleset commands, open findings
// and person-only findings. It performs no I/O, uses no clock or randomness,
// never holds or reports a token and never uses an admin credential.
package enforce
