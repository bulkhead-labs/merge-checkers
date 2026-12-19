// Command noskip reads `go test -json` output, echoes it, prints a summary
// and exits 1 if any test was skipped. Package-level "no test files" events
// are ignored.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type testEvent struct {
	Action string `json:"Action"`
	Test   string `json:"Test"`
	Output string `json:"Output"`
}

func main() {
	os.Exit(run(os.Stdin, os.Stdout))
}

func run(in io.Reader, out io.Writer) int {
	reader := bufio.NewReader(in)
	passed, skipped := 0, 0
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			if _, werr := io.WriteString(out, line); werr != nil {
				fmt.Fprintf(os.Stderr, "noskip: write: %v\n", werr)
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
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "noskip: read: %v\n", err)
			return 1
		}
	}
	fmt.Fprintf(out, "tests: %d passed, %d skipped\n", passed, skipped)
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "noskip: %d skipped test(s); skipped tests are not allowed\n", skipped)
		return 1
	}
	return 0
}
