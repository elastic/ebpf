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
	"testing"

	"github.com/stretchr/testify/require"
)

// Runs BPFTcFilterTests, the BPF_PROG_RUN-based gtest binary for the TcFilter
// probe.
func TestTcFilter(t *testing.T) {
	cmd := exec.Command(tcTestPath)
	cmd.Env = os.Environ()
	cmd.Env = append(cmd.Env, fmt.Sprintf("ELASTIC_EBPF_TC_FILTER_OBJ_PATH=%s", tcObjPath))
	output, err := cmd.Output()
	require.NoError(t, err, "error running Tc filter tests: %s\n", string(output))
}

func TestMain(m *testing.M) {
	code := m.Run()

	if inBluebox {
		if err := WriteResultToConsole(code); err != nil {
			fmt.Fprintf(os.Stderr, "could not write test result to console: %v\n", err)
		}
	}

	os.Exit(code)
}
