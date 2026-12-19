// Package devstack runs one `mc dev` stack: Postgres through pgcluster,
// ghfake and the selected role processes, all under <worktree>/.mc/<name>/,
// with derived loopback ports, stack.json, process-group shutdown and pidfile
// reclaim. It only orchestrates processes; roles never learn they run under
// `mc dev`.
package devstack
