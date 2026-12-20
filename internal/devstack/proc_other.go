//go:build !linux

package devstack

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func platformSupported() bool { return false }

func configureSysProcAttr(cmd *exec.Cmd) {}

func platformLock(f *os.File) error {
	return errors.New("mc dev: Linux only for now")
}

func platformUnlock(f *os.File) error { return nil }

func isLockBusy(err error) bool { return false }

func currentProcessRecord(pid int, exe string, argv []string) (ProcessRecord, error) {
	return ProcessRecord{}, errors.New("mc dev: Linux only for now")
}

func waitExecRecord(pid int, wantExe string, wantArgv []string, timeout time.Duration) (ProcessRecord, error) {
	return ProcessRecord{}, errors.New("mc dev: Linux only for now")
}

func processMatches(rec ProcessRecord) bool { return false }
func processAlive(pid int) bool             { return false }
func procStat(pid int) (state byte, pgrp int, startTicks uint64, err error) {
	return 0, 0, 0, errors.New("mc dev: Linux only for now")
}
func procStatDetail(pid int) (state byte, ppid, pgrp int, startTicks uint64, err error) {
	return 0, 0, 0, 0, errors.New("mc dev: Linux only for now")
}
func signalProcess(pid int, sig syscall.Signal) error {
	return errors.New("mc dev: Linux only for now")
}
func signalGroup(pgid int, sig syscall.Signal) error {
	return errors.New("mc dev: Linux only for now")
}
func processGroupAlive(pgid int) bool                    { return false }
func waitPIDGone(pid int, timeout time.Duration) bool    { return true }
func waitGroupGone(pgid int, timeout time.Duration) bool { return true }
func readExe(pid int) string                             { return "" }
