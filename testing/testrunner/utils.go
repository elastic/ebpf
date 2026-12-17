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

// WriteResultToKmsg logs the result of the test run as a kernel message, which
// run_tests.sh checks for instead of go test's final "PASS".
//
// Writing to the console is not reliable resulting in race conditions and flaky tests.
// With a kernel message the kernel prints it as a line, in order, and everything is
// flushed before power off.
func WriteResultToKmsg(code int) error {
	kmsg, err := os.OpenFile("/dev/kmsg", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer kmsg.Close()

	result := "PASS"
	if code != 0 {
		result = fmt.Sprintf("FAIL (exit code %d)", code)
	}
	// One write is one message. <0> is KERN_EMERG, the only level that is
	// printed whatever the console loglevel of the kernel under test.
	_, err = fmt.Fprintf(kmsg, "<0>TESTRUNNER RESULT: %s\n", result)
	return err
}
