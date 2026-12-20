package devstack

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"path/filepath"
)

const (
	portBase  = 20000
	portCount = 10000
	portLast  = portBase + portCount - 1
)

// DerivePort maps a stack directory and listener service to a stable port in
// 20000-29999: 20000 + uint32(sha256(absStackDir || 0x00 || service)[:4]) % 10000.
func DerivePort(stackDir, service string) (int, error) {
	abs, err := filepath.Abs(stackDir)
	if err != nil {
		return 0, fmt.Errorf("devstack: resolve stack directory: %w", err)
	}
	abs = filepath.Clean(abs)
	h := sha256.New()
	_, _ = h.Write([]byte(abs))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(service))
	sum := h.Sum(nil)
	offset := binary.BigEndian.Uint32(sum[:4]) % portCount
	return portBase + int(offset), nil
}

// portAllocator hands out distinct, probed loopback ports for one stack.
type portAllocator struct {
	stackDir string
	used     map[int]bool
	probe    func(port int) error
}

func newPortAllocator(stackDir string) *portAllocator {
	return &portAllocator{
		stackDir: stackDir,
		used:     map[int]bool{},
		probe:    probeLoopbackPort,
	}
}

// alloc picks the derived port for service and bumps past clashes and ports
// this stack already holds. It marks the chosen port used.
func (a *portAllocator) alloc(service string) (int, error) {
	start, err := DerivePort(a.stackDir, service)
	if err != nil {
		return 0, err
	}
	return a.allocFrom(service, start)
}

// allocFrom probes ports starting at start, wrapping inside 20000-29999 and
// skipping ports already used by this stack.
func (a *portAllocator) allocFrom(service string, start int) (int, error) {
	port, err := nextFreePort(start, a.used, a.probe)
	if err != nil {
		return 0, fmt.Errorf("devstack: allocate port for %s: %w", service, err)
	}
	a.used[port] = true
	return port, nil
}

// retry moves a failed listener allocation to the next free port, releasing
// the old port from this stack's set.
func (a *portAllocator) retry(service string, failed int) (int, error) {
	delete(a.used, failed)
	start := failed + 1
	if start > portLast {
		start = portBase
	}
	return a.allocFrom(service, start)
}

func nextFreePort(start int, used map[int]bool, probe func(int) error) (int, error) {
	if start < portBase || start > portLast {
		start = portBase
	}
	for offset := 0; offset < portCount; offset++ {
		port := portBase + (start-portBase+offset)%portCount
		if used[port] {
			continue
		}
		if err := probe(port); err == nil {
			return port, nil
		}
	}
	return 0, errors.New("no free loopback port left in 20000-29999")
}

func probeLoopbackPort(port int) error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	return ln.Close()
}
