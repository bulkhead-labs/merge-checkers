package ghfake

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func isLoopbackAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Run is the process form of ghfake used by `mc dev ghfake`. It reads the
// control token as one line from stdin, listens only on a loopback address and
// prints one ready line on stdout.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc dev ghfake", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "", "loopback listen address, e.g. 127.0.0.1:0")
	stateDir := fs.String("state-dir", "", "directory for state.json and bare git repos")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "mc dev ghfake: unexpected arguments")
		return 2
	}
	if *addr == "" || *stateDir == "" {
		fmt.Fprintln(stderr, "usage: mc dev ghfake --addr 127.0.0.1:0 --state-dir DIR")
		return 2
	}
	if !isLoopbackAddr(*addr) {
		fmt.Fprintf(stderr, "mc dev ghfake: --addr must be a loopback address, got %q\n", *addr)
		return 2
	}
	// Read the control token as one line from stdin. It is never written to
	// disk, logs, argv or the environment.
	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(stderr, "mc dev ghfake: failed to read control token from stdin")
		return 1
	}
	token := strings.TrimRight(line, "\r\n")
	if token == "" {
		fmt.Fprintln(stderr, "mc dev ghfake: control token required on stdin")
		return 1
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	fake, err := Open(Config{
		StateDir:     *stateDir,
		Logger:       logger,
		ControlToken: token,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mc dev ghfake: %v\n", err)
		return 1
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		_ = fake.Close()
		fmt.Fprintf(stderr, "mc dev ghfake: listen: %v\n", err)
		return 1
	}
	endpoint := listener.Addr().String()
	if tcp, ok := listener.Addr().(*net.TCPAddr); ok && tcp.IP != nil {
		endpoint = net.JoinHostPort(tcp.IP.String(), fmt.Sprintf("%d", tcp.Port))
	}
	base := "http://" + endpoint
	ready := struct {
		Event  string `json:"event"`
		APIURL string `json:"api_url"`
		GitURL string `json:"git_url"`
	}{
		Event:  "ready",
		APIURL: base + "/api/v3/",
		GitURL: base + "/",
	}
	lineBytes, _ := json.Marshal(ready)
	if _, err := fmt.Fprintln(stdout, string(lineBytes)); err != nil {
		_ = listener.Close()
		_ = fake.Close()
		fmt.Fprintf(stderr, "mc dev ghfake: write ready line: %v\n", err)
		return 1
	}
	server := &http.Server{Handler: fake.Handler()}
	serveErr := make(chan error, 1)
	go func() {
		err := server.Serve(listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	exitCode := 0
	select {
	case <-sigCh:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = server.Shutdown(ctx)
		cancel()
		<-serveErr
	case err := <-serveErr:
		if err != nil {
			fmt.Fprintf(stderr, "mc dev ghfake: serve: %v\n", err)
			exitCode = 1
		}
	}
	if err := fake.Close(); err != nil && exitCode == 0 {
		fmt.Fprintf(stderr, "mc dev ghfake: close: %v\n", err)
		exitCode = 1
	}
	return exitCode
}
