// Command noskip reads `go test -json` output, echoes it, prints a summary
// with the five slowest top-level tests and exits 1 if any test was skipped or,
// when -max-test-time is set, if any top-level test took longer than the
// limit. Package-level "no test files" events are ignored.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const slowestShown = 5

type testEvent struct {
	Action  string   `json:"Action"`
	Package string   `json:"Package"`
	Test    string   `json:"Test"`
	Output  string   `json:"Output"`
	Elapsed *float64 `json:"Elapsed"`
}

type testKey struct {
	pkg  string
	name string
}

type slowTest struct {
	pkg     string
	name    string
	elapsed float64
}

func main() {
	os.Exit(runMain(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// runMain parses the flags and runs the filter. Only the absence of
// -max-test-time disables the limit; an empty or invalid value is rejected or
// disables nothing else.
func runMain(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("noskip", flag.ContinueOnError)
	fs.SetOutput(errOut)
	maxStr := fs.String("max-test-time", "", "fail when a top-level test takes longer than this positive duration, e.g. 120s")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "noskip: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	var limit time.Duration
	if *maxStr != "" {
		d, err := time.ParseDuration(*maxStr)
		if err != nil || d <= 0 {
			fmt.Fprintf(errOut, "noskip: invalid -max-test-time %q: must be a positive duration, like 120s\n", *maxStr)
			return 2
		}
		limit = d
	}
	return run(in, out, errOut, limit)
}

func run(in io.Reader, out, errOut io.Writer, limit time.Duration) int {
	reader := bufio.NewReader(in)
	passed, skipped := 0, 0
	slowest := make(map[testKey]float64)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			if _, werr := io.WriteString(out, line); werr != nil {
				fmt.Fprintf(errOut, "noskip: write: %v\n", werr)
				return 1
			}
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "{") {
				var ev testEvent
				if json.Unmarshal([]byte(trimmed), &ev) == nil && ev.Test != "" {
					switch ev.Action {
					case "pass":
						passed++
					case "skip":
						skipped++
					}
					if ev.Elapsed != nil && (ev.Action == "pass" || ev.Action == "fail" || ev.Action == "skip") {
						name := ev.Test
						if i := strings.IndexByte(name, '/'); i >= 0 {
							name = name[:i]
						}
						key := testKey{pkg: ev.Package, name: name}
						if prev, ok := slowest[key]; !ok || *ev.Elapsed > prev {
							slowest[key] = *ev.Elapsed
						}
					}
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Fprintf(errOut, "noskip: read: %v\n", err)
			return 1
		}
	}
	fmt.Fprintf(out, "tests: %d passed, %d skipped\n", passed, skipped)
	sorted := sortedSlowTests(slowest)
	printSlowest(out, sorted)
	overLimit := false
	if limit > 0 {
		for _, t := range sorted {
			if t.elapsed > limit.Seconds() {
				fmt.Fprintf(errOut, "noskip: %s %s took %.2fs, over the %s limit\n", t.pkg, t.name, t.elapsed, formatSeconds(limit.Seconds()))
				overLimit = true
			}
		}
	}
	if skipped > 0 {
		fmt.Fprintf(errOut, "noskip: %d skipped test(s); skipped tests are not allowed\n", skipped)
		return 1
	}
	if overLimit {
		return 1
	}
	return 0
}

// sortedSlowTests orders top-level tests slowest first, breaking ties by
// package then test name.
func sortedSlowTests(m map[testKey]float64) []slowTest {
	out := make([]slowTest, 0, len(m))
	for k, v := range m {
		out = append(out, slowTest{pkg: k.pkg, name: k.name, elapsed: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].elapsed != out[j].elapsed {
			return out[i].elapsed > out[j].elapsed
		}
		if out[i].pkg != out[j].pkg {
			return out[i].pkg < out[j].pkg
		}
		return out[i].name < out[j].name
	})
	return out
}

func printSlowest(out io.Writer, sorted []slowTest) {
	if len(sorted) == 0 {
		fmt.Fprintln(out, "slowest top-level tests: none")
		return
	}
	fmt.Fprintln(out, "slowest top-level tests:")
	for i, t := range sorted {
		if i == slowestShown {
			break
		}
		fmt.Fprintf(out, "  %.2fs  %s %s\n", t.elapsed, t.pkg, t.name)
	}
}

// formatSeconds renders a duration in seconds without trailing zeros, so
// 120s prints as "120s" rather than "2m0s".
func formatSeconds(sec float64) string {
	return strconv.FormatFloat(sec, 'f', -1, 64) + "s"
}
