// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/StarlightDaemon/trinium/internal/client"
)

func TestEnvironment(t *testing.T) {
	r := client.Route{Host: "github.com", Path: "example/project.git"}
	base := []string{"PATH=/usr/bin", "GH_TOKEN=old", "github_token=old", "GH_ENTERPRISE_TOKEN=old", "GH_HOST=evil.example", "GH_CONFIG_DIR=/home/u/.config/gh", "GH_REPO=other/repo", "HOME=/home/u", "TRINIUM_LEVEL=write"}
	env := environment(base, r, "minted", "/tmp/scratch")
	joined := "\n" + strings.Join(env, "\n") + "\n"
	for _, want := range []string{"\nPATH=/usr/bin\n", "\nHOME=/home/u\n", "\nGH_TOKEN=minted\n", "\nGITHUB_TOKEN=minted\n", "\nGH_REPO=example/project\n", "\nGH_CONFIG_DIR=/tmp/scratch\n", "\nGH_PROMPT_DISABLED=1\n"} {
		if !strings.Contains(joined, want) {
			t.Fatal("missing", want, env)
		}
	}
	for _, gone := range []string{"old", "evil.example", "other/repo", "/home/u/.config/gh", "TRINIUM_LEVEL", "GH_HOST="} {
		if strings.Contains(joined, gone) {
			t.Fatal("kept", gone, env)
		}
	}
	// Another host is named explicitly so the tool does not default to github.com.
	r.Host = "git.example.internal"
	joined = strings.Join(environment(nil, r, "minted", "/s"), "\n")
	if !strings.Contains(joined, "GH_HOST=git.example.internal") || !strings.Contains(joined, "GH_ENTERPRISE_TOKEN=minted") || !strings.Contains(joined, "GH_REPO=git.example.internal/example/project") {
		t.Fatal(joined)
	}
}

func TestExecuteArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"0", "pr"}, {"0", "pr", "--"}, {"0", "pr", "gh", "pr"}, {"0", "--", "pr", "gh"}} {
		if code, err := execute(t.TempDir(), args); err == nil || code != 1 || !strings.Contains(err.Error(), "exec requires") {
			t.Fatal(args, code, err)
		}
	}
}

// TestMain lets the test program stand in for a command run under exec.
func TestMain(m *testing.M) {
	switch os.Getenv("TRINIUM_TEST_CHILD") {
	case "exit":
		os.Exit(7)
	case "hang":
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func child(t *testing.T, mode string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "TRINIUM_TEST_CHILD="+mode)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

func TestSupervise(t *testing.T) {
	quiet := make(chan os.Signal)
	if code, err := supervise(child(t, "exit"), quiet, time.Minute); code != 7 || err != nil {
		t.Fatal("exit status not passed on", code, err)
	}

	// An interrupt stops the command and reports 130.
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTERM
	cmd := child(t, "hang")
	began := time.Now()
	code, err := supervise(cmd, signals, time.Minute)
	if code != 130 || err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatal(code, err)
	}
	if cmd.ProcessState == nil || cmd.ProcessState.Success() || time.Since(began) > 10*time.Second {
		t.Fatal("command not stopped on interrupt", cmd.ProcessState)
	}

	// The time limit stops the command and reports 124.
	cmd = child(t, "hang")
	began = time.Now()
	code, err = supervise(cmd, quiet, 200*time.Millisecond)
	if code != 124 || err == nil || !strings.Contains(err.Error(), "ran longer than") {
		t.Fatal(code, err)
	}
	if cmd.ProcessState == nil || cmd.ProcessState.Success() || time.Since(began) > 10*time.Second {
		t.Fatal("command not stopped at the time limit", cmd.ProcessState)
	}
}
