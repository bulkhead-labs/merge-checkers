// Command fakerole stands in for mc serve/signer/worker in devstack tests. It
// reads MC_LISTEN_ADDR, binds 127.0.0.1, prints a JSON ready line and waits
// for SIGTERM. Extra arguments select test failure/shutdown modes.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "fakerole: role argument required")
		os.Exit(2)
	}
	role := os.Args[1]
	ignoreTerm := false
	grandchildPIDFile := ""
	failBeforeReady := false
	bindFailMarker := ""
	exitAfter := time.Duration(0)
	for _, arg := range os.Args[2:] {
		switch {
		case arg == "ignore-term":
			ignoreTerm = true
		case arg == "fail-before-ready":
			failBeforeReady = true
		case strings.HasPrefix(arg, "grandchild="):
			grandchildPIDFile = strings.TrimPrefix(arg, "grandchild=")
		case strings.HasPrefix(arg, "bind-fail-once="):
			bindFailMarker = strings.TrimPrefix(arg, "bind-fail-once=")
		case strings.HasPrefix(arg, "exit-after-ready="):
			d, err := time.ParseDuration(strings.TrimPrefix(arg, "exit-after-ready="))
			if err != nil {
				fmt.Fprintf(os.Stderr, "fakerole: bad exit-after-ready: %v\n", err)
				os.Exit(2)
			}
			exitAfter = d
		default:
			fmt.Fprintf(os.Stderr, "fakerole: unknown mode %q\n", arg)
			os.Exit(2)
		}
	}
	if failBeforeReady {
		fmt.Fprintln(os.Stderr, "fakerole: failing before ready")
		os.Exit(1)
	}
	if bindFailMarker != "" {
		f, err := os.OpenFile(bindFailMarker, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err == nil {
			_, _ = f.WriteString("failed once\n")
			_ = f.Close()
			fmt.Fprintf(os.Stderr, "fakerole: listen tcp 127.0.0.1:0: bind: address already in use\n")
			os.Exit(1)
		}
		if !os.IsExist(err) {
			fmt.Fprintf(os.Stderr, "fakerole: bind-fail marker: %v\n", err)
			os.Exit(1)
		}
	}

	var grandchild *exec.Cmd
	if grandchildPIDFile != "" {
		grandchild = exec.Command("sleep", "300")
		if err := grandchild.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "fakerole: start grandchild: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(grandchildPIDFile, []byte(strconv.Itoa(grandchild.Process.Pid)+"\n"), 0o600); err != nil {
			_ = grandchild.Process.Kill()
			fmt.Fprintf(os.Stderr, "fakerole: write grandchild pid: %v\n", err)
			os.Exit(1)
		}
	}
	stopGrandchild := func() {
		if grandchild != nil {
			_ = grandchild.Process.Signal(syscall.SIGTERM)
			_ = grandchild.Wait()
		}
	}

	var listener net.Listener
	ready := map[string]any{"event": "ready"}
	if role == "serve" || role == "signer" {
		addr := os.Getenv("MC_LISTEN_ADDR")
		if addr == "" {
			fmt.Fprintln(os.Stderr, "fakerole: MC_LISTEN_ADDR is required")
			os.Exit(2)
		}
		var err error
		listener, err = net.Listen("tcp", addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fakerole: listen %s: %v\n", addr, err)
			os.Exit(1)
		}
		ready["url"] = "http://" + listener.Addr().String()
	}
	line, _ := json.Marshal(ready)
	if _, err := fmt.Fprintln(os.Stdout, string(line)); err != nil {
		if listener != nil {
			_ = listener.Close()
		}
		stopGrandchild()
		os.Exit(1)
	}
	if exitAfter > 0 {
		time.AfterFunc(exitAfter, func() {
			stopGrandchild()
			os.Exit(2)
		})
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	if ignoreTerm {
		for range sigCh {
		}
	}
	<-sigCh
	if listener != nil {
		_ = listener.Close()
	}
	stopGrandchild()
}
