//go:build !linux

package pgcluster

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

func platformUnsupported() error {
	return errors.New("pgcluster: only Linux is supported for now")
}

func platformLock(*os.File) error                 { return platformUnsupported() }
func platformUnlock(*os.File) error               { return platformUnsupported() }
func isLockBusy(error) bool                       { return false }
func ownedByCurrentUser(os.FileInfo) bool         { return false }
func acquireLock(context.Context, *os.File) error { return platformUnsupported() }
func configureSysProcAttr(*exec.Cmd)              {}
func processMatches(int, string, string) bool     { return false }
func processAlive(int) bool                       { return false }
func waitPIDGone(int, time.Duration) bool         { return false }
func signalInterrupt(int) error                   { return platformUnsupported() }
func signalQuit(int) error                        { return platformUnsupported() }
func signalKill(int) error                        { return platformUnsupported() }
