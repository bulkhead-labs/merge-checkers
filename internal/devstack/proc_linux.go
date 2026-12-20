//go:build linux

package devstack

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func platformSupported() bool { return true }

func configureSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGTERM,
	}
}

func platformLock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func platformUnlock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

func isLockBusy(err error) bool {
	return errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN)
}

func procStatDetail(pid int) (state byte, ppid, pgrp int, startTicks uint64, err error) {
	if pid <= 0 {
		return 0, 0, 0, 0, errors.New("invalid pid")
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, 0, 0, err
	}
	text := string(data)
	idx := strings.LastIndexByte(text, ')')
	if idx < 0 || idx+1 >= len(text) {
		return 0, 0, 0, 0, errors.New("malformed /proc stat")
	}
	fields := strings.Fields(text[idx+1:])
	if len(fields) < 20 {
		return 0, 0, 0, 0, errors.New("short /proc stat")
	}
	state = fields[0][0]
	ppid, err = strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	pgrp, err = strconv.Atoi(fields[2])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	startTicks, err = strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return state, ppid, pgrp, startTicks, nil
}

func procStat(pid int) (state byte, pgrp int, startTicks uint64, err error) {
	state, _, pgrp, startTicks, err = procStatDetail(pid)
	return state, pgrp, startTicks, err
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	state, _, _, err := procStat(pid)
	if err != nil {
		return false
	}
	return state != 'Z' && state != 'X'
}

func readCmdline(pid int) []string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(data) == 0 {
		return nil
	}
	args := strings.Split(string(data), "\x00")
	for len(args) > 0 && args[len(args)-1] == "" {
		args = args[:len(args)-1]
	}
	return args
}

func readExe(pid int) string {
	target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(target, " (deleted)")
}

func sameSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func samePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ea, err := filepath.EvalSymlinks(a)
	if err != nil {
		ea = filepath.Clean(a)
	}
	eb, err := filepath.EvalSymlinks(b)
	if err != nil {
		eb = filepath.Clean(b)
	}
	return filepath.Clean(ea) == filepath.Clean(eb)
}

// currentProcessRecord captures pid, pgid, start ticks, exe and argv so a
// later reclaim can verify it before signalling. It refuses to return an
// incomplete record.
func currentProcessRecord(pid int, exe string, argv []string) (ProcessRecord, error) {
	_, pgrp, startTicks, err := procStat(pid)
	if err != nil {
		return ProcessRecord{}, err
	}
	if exe == "" {
		exe = readExe(pid)
	}
	if len(argv) == 0 {
		argv = readCmdline(pid)
	}
	rec := ProcessRecord{
		PID:        pid,
		PGID:       pgrp,
		StartTicks: startTicks,
		Exe:        exe,
		Argv:       append([]string(nil), argv...),
	}
	if err := rec.complete(); err != nil {
		return ProcessRecord{}, err
	}
	return rec, nil
}

// waitExecRecord waits for the started child's /proc entry to settle on the
// executed image and command line before capturing its record. Right after
// Start, /proc can still show the parent's exe or an empty cmdline until exec
// finishes; it polls for the exact expected record and fails fast if the
// child exits first.
func waitExecRecord(pid int, wantExe string, wantArgv []string, timeout time.Duration) (ProcessRecord, error) {
	if pid <= 0 {
		return ProcessRecord{}, errors.New("invalid pid")
	}
	if wantExe == "" || len(wantArgv) == 0 {
		return ProcessRecord{}, errors.New("waitExecRecord: want exe and argv")
	}
	deadline := time.Now().Add(timeout)
	for {
		if !processAlive(pid) {
			return ProcessRecord{}, fmt.Errorf("process %d exited before its exec record settled", pid)
		}
		if samePath(readExe(pid), wantExe) && sameSlice(readCmdline(pid), wantArgv) {
			rec, err := currentProcessRecord(pid, wantExe, wantArgv)
			if err == nil {
				return rec, nil
			}
		}
		if !time.Now().Before(deadline) {
			return ProcessRecord{}, fmt.Errorf("process %d exec record did not settle within %s", pid, timeout)
		}
		time.Sleep(time.Millisecond)
	}
}

// processMatches reports whether rec still names the same live process: same
// pid, start time, executable, command line and process group. Process names
// are never used for matching.
func processMatches(rec ProcessRecord) bool {
	if rec.PID <= 0 || rec.StartTicks == 0 || rec.Exe == "" || len(rec.Argv) == 0 {
		return false
	}
	state, pgrp, startTicks, err := procStat(rec.PID)
	if err != nil || state == 'Z' || state == 'X' {
		return false
	}
	if startTicks != rec.StartTicks {
		return false
	}
	if rec.PGID > 0 && pgrp != rec.PGID {
		return false
	}
	if !samePath(readExe(rec.PID), rec.Exe) {
		return false
	}
	return sameSlice(readCmdline(rec.PID), rec.Argv)
}

func signalProcess(pid int, sig syscall.Signal) error {
	if pid <= 0 {
		return errors.New("invalid pid")
	}
	err := syscall.Kill(pid, sig)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func signalGroup(pgid int, sig syscall.Signal) error {
	if pgid <= 0 {
		return errors.New("invalid process group")
	}
	err := syscall.Kill(-pgid, sig)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func processGroupAlive(pgid int) bool {
	if pgid <= 0 {
		return false
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		state, pgrp, _, err := procStat(pid)
		if err != nil || state == 'Z' || state == 'X' {
			continue
		}
		if pgrp == pgid {
			return true
		}
	}
	return false
}

func waitPIDGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !processAlive(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func waitGroupGone(pgid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !processGroupAlive(pgid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}
