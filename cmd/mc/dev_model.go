package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
)

const defaultDevModelScript = `{"v":1,"default":{"kind":"ok","verdict":"deny","findings":[]}}`

func runDevModel(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc dev model", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	addr := fs.String("addr", "", "loopback listen address, e.g. 127.0.0.1:PORT")
	scriptPath := fs.String("script", "", "fakemodel-script-v1 JSON file (default returns a valid deny verdict)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stdout, "usage: mc dev model --addr 127.0.0.1:PORT [--script FILE]")
			return 0
		}
		fmt.Fprintf(stderr, "mc dev model: %v\n", err)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc dev model: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *addr == "" {
		fmt.Fprintln(stderr, "mc dev model: --addr is required")
		return 2
	}
	host, port, err := net.SplitHostPort(*addr)
	if err != nil || host == "" || port == "" {
		fmt.Fprintln(stderr, "mc dev model: --addr must be 127.0.0.1:PORT")
		return 2
	}
	if host != "127.0.0.1" {
		fmt.Fprintln(stderr, "mc dev model: --addr host must be 127.0.0.1")
		return 2
	}
	script, err := fakemodel.ParseScript([]byte(defaultDevModelScript))
	if err != nil {
		fmt.Fprintln(stderr, "mc dev model: invalid built-in script")
		return 1
	}
	if *scriptPath != "" {
		script, err = fakemodel.LoadScript(*scriptPath)
		if err != nil {
			fmt.Fprintf(stderr, "mc dev model: script: %v\n", err)
			return 2
		}
	}
	server, err := fakemodel.NewServer(script)
	if err != nil {
		fmt.Fprintf(stderr, "mc dev model: %v\n", err)
		return 2
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "mc dev model: listen %s: %v\n", *addr, err)
		return 1
	}
	defer ln.Close()
	line, err := json.Marshal(struct {
		Event string `json:"event"`
		URL   string `json:"url"`
	}{Event: "ready", URL: "http://" + ln.Addr().String()})
	if err != nil {
		fmt.Fprintln(stderr, "mc dev model: encode ready line")
		return 1
	}
	httpSrv := &http.Server{Handler: server.Handler(), ReadHeaderTimeout: 10 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.Serve(ln) }()
	if _, err := fmt.Fprintln(stdout, string(line)); err != nil {
		_ = httpSrv.Close()
		return 1
	}
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case <-sigCtx.Done():
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "mc dev model: serve: %v\n", err)
			return 1
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return 0
}
