package devstack

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// MemoryReport is the summed proportional set size (PSS) of one stack's
// supervisor, Postgres and child process groups.
type MemoryReport struct {
	PSSBytes  uint64
	Processes int
}

func (m MemoryReport) MiB() float64 {
	return float64(m.PSSBytes) / (1024 * 1024)
}

// MeasurePSS sums /proc/<pid>/smaps_rollup Pss over the supervisor, the
// processes in the stack's child pidfiles and their process groups, and the
// Postgres postmaster with all its descendants (Postgres puts aux processes in
// their own process groups, so descendants are followed too).
func MeasurePSS(stackDir string) (MemoryReport, error) {
	seedPIDs := map[int]bool{}
	groups := map[int]bool{}

	if rec, err := readProcessRecord(filepath.Join(stackDir, supervisorPIDName)); err == nil {
		seedPIDs[rec.PID] = true
	}
	if entries, err := os.ReadDir(filepath.Join(stackDir, runDirName)); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pid") {
				continue
			}
			rec, err := readProcessRecord(filepath.Join(stackDir, runDirName, entry.Name()))
			if err != nil {
				continue
			}
			seedPIDs[rec.PID] = true
			pgid := rec.PGID
			if pgid <= 0 {
				pgid = rec.PID
			}
			groups[pgid] = true
		}
	}
	if data, err := os.ReadFile(filepath.Join(stackDir, "pg", "data", "postmaster.pid")); err == nil {
		line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
		if pid, err := strconv.Atoi(line); err == nil && pid > 0 {
			seedPIDs[pid] = true
		}
	}

	type procInfo struct {
		ppid  int
		pgrp  int
		state byte
	}
	procs := map[int]procInfo{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return MemoryReport{}, fmt.Errorf("read /proc: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		state, ppid, pgrp, _, err := procStatDetail(pid)
		if err != nil {
			continue
		}
		procs[pid] = procInfo{ppid: ppid, pgrp: pgrp, state: state}
	}

	selected := map[int]bool{}
	for pid := range seedPIDs {
		if _, ok := procs[pid]; ok {
			selected[pid] = true
		}
	}
	for pid, info := range procs {
		if groups[info.pgrp] {
			selected[pid] = true
		}
	}
	// Add every descendant of a selected process (Postgres aux processes and
	// fake-role grandchildren).
	for changed := true; changed; {
		changed = false
		for pid, info := range procs {
			if selected[pid] || selected[info.ppid] {
				if !selected[pid] {
					selected[pid] = true
					changed = true
				}
			}
		}
	}

	var report MemoryReport
	for pid := range selected {
		info := procs[pid]
		if info.state == 'Z' || info.state == 'X' {
			continue
		}
		pss, err := readPSS(pid)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return MemoryReport{}, err
		}
		report.PSSBytes += pss
		report.Processes++
	}
	return report, nil
}

func readPSS(pid int) (uint64, error) {
	path := fmt.Sprintf("/proc/%d/smaps_rollup", pid)
	f, err := os.Open(path)
	if err == nil {
		defer f.Close()
		return sumPssLines(f)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	f, err = os.Open(fmt.Sprintf("/proc/%d/smaps", pid))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return sumPssLines(f)
}

func sumPssLines(r interface{ Read([]byte) (int, error) }) (uint64, error) {
	scanner := bufio.NewScanner(r)
	var total uint64
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "Pss:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		total += kb * 1024
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return total, nil
}
