// SPDX-License-Identifier: Elastic-2.0

/*
 * Copyright 2022 Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under
 * one or more contributor license agreements. Licensed under the Elastic
 * License 2.0; you may not use this file except in compliance with the Elastic
 * License 2.0.
 */

package testrunner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// Path to the TC filter test binary and probe
var (
	tcTestPath = "/BPFTcFilterTests"
	tcObjPath  = "/TcFilter.bpf.o"
)

// set by init when running in the bluebox test env
var inBluebox = false

// init will run at startup and figure out if we're running in the bluebox test env or not,
// and set paths for the binaries as needed
func init() {
	cmd := exec.Command("git", "rev-parse", "--show-toplevel")
	gitRootPath, err := cmd.CombinedOutput()
	// if there's an error, assume that we're in the test environment,
	// and we're using the root path
	if err != nil {
		inBluebox = true
		fmt.Printf("using path '%s' for BPFTcFilterTests\n", tcTestPath)
		return
	}
	// if we have a root path, create the path to the packaged artifacts
	// convert GOARCH values to the gcc tuple values
	var arch string
	switch runtime.GOARCH {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		arch = "aarch64"
	default:
		fmt.Printf("unsupported arch %s, reverting to root path for BPFTcFilterTests\n", runtime.GOARCH)
		return
	}
	rootEbpfPath := strings.TrimSpace(string(gitRootPath))

	// if running in a non-root path, assume we're not in bluebox, set binary path accordingly

	artifactDir := fmt.Sprintf("artifacts-%s", arch)
	tcTestPath = filepath.Join(rootEbpfPath, artifactDir, "package/bin/BPFTcFilterTests")
	tcObjPath = filepath.Join(rootEbpfPath, artifactDir, "package/probes/TcFilter.bpf.o")

	fmt.Printf("using path '%s' for BPFTcFilterTests\n", tcTestPath)
}

// TCSBRK from asm-generic/ioctls.h, same value on x86_64 and aarch64. With a
// non-zero argument it is tcdrain(): wait until all output has been sent.
const tcsbrk = 0x5409

// WriteResultToConsole writes the result of the test run straight to
// /dev/console and waits until the console has sent it. The bluebox init relays
// our stdout to the console through a pipe and powers the VM off as soon as we
// exit, without waiting for the console to send what is still buffered. On slow
// consoles (e.g. PREEMPT_RT kernels) that loses the end of the output, so
// run_tests.sh checks for this line instead of go test's final "PASS".
func WriteResultToConsole(code int) error {
	console, err := os.OpenFile("/dev/console", os.O_WRONLY|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer console.Close()

	result := "PASS"
	if code != 0 {
		result = fmt.Sprintf("FAIL (exit code %d)", code)
	}
	// Start on a new line, in case the console is in the middle of one
	if _, err := fmt.Fprintf(console, "\nTESTRUNNER RESULT: %s\n", result); err != nil {
		return err
	}

	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, console.Fd(), tcsbrk, 1); errno != 0 {
		return errno
	}
	return nil
}
