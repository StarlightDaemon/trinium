// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/StarlightDaemon/trinium/internal/client"
)

// execLimit is below the shortest sensible session lifetime, so a hung
// command cannot outlive the token it was given.
const execLimit = 10 * time.Minute

// withheld are variables a provider tool would read a credential or its
// own configuration from. The command gets only the token minted here.
var withheld = []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_HOST", "GH_REPO", "GH_CONFIG_DIR", "GH_PROMPT_DISABLED", "TRINIUM_LEVEL"}

// environment is the caller's environment without those, plus the token.
func environment(base []string, r client.Route, token, scratch string) []string {
	var env []string
	for _, kv := range base {
		name, _, _ := strings.Cut(kv, "=")
		keep := true
		for _, w := range withheld {
			keep = keep && !strings.EqualFold(name, w)
		}
		if keep {
			env = append(env, kv)
		}
	}
	repo := strings.TrimSuffix(r.Path, ".git")
	if r.Host != "github.com" {
		// The GitHub CLI reads these two, not GH_TOKEN, for other hosts.
		env = append(env, "GH_HOST="+r.Host, "GH_ENTERPRISE_TOKEN="+token, "GITHUB_ENTERPRISE_TOKEN="+token)
		repo = r.Host + "/" + repo
	}
	return append(env, "GH_TOKEN="+token, "GITHUB_TOKEN="+token, "GH_REPO="+repo, "GH_CONFIG_DIR="+scratch, "GH_PROMPT_DISABLED=1")
}

// execute runs one command with a token for one API level and ends the
// session, which revokes the token, when the command stops for any reason.
func execute(dir string, args []string) (int, error) {
	usage := errors.New("exec requires a route index, an API level, then -- and the command to run")
	if len(args) < 4 || args[2] != "--" {
		return 1, usage
	}
	cfg, err := client.Load(dir)
	if err != nil {
		return 1, err
	}
	index, err := strconv.Atoi(args[0])
	if err != nil || index < 0 || index >= len(cfg.Routes) {
		return 1, errors.New("route index invalid")
	}
	route := cfg.Routes[index]
	// The program is resolved before anything is minted.
	program, err := exec.LookPath(args[3])
	if err != nil {
		return 1, errors.New("command not found")
	}
	scratch, err := os.MkdirTemp("", "trinium-exec-")
	if err != nil {
		return 1, errors.New("cannot create a private working folder")
	}
	defer os.RemoveAll(scratch)
	// Signals are held from before the token exists until after the session
	// has ended, so an interrupt at any point still ends the session.
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(signals)
	lease, err := client.Acquire(dir, cfg, route, args[1])
	if err != nil {
		if errors.Is(err, client.ErrContext) {
			return 1, errors.New("that level is not an API level of the route")
		}
		return 1, err
	}
	defer func() {
		if !lease.Release() {
			fmt.Fprintln(os.Stderr, "triniumctl: warning: the server did not confirm the session ended; the token lasts until the session expires")
		}
	}()
	select {
	case <-signals:
		return 130, errors.New("interrupted before the command started")
	default:
	}

	cmd := exec.Command(program, args[4:]...)
	cmd.Env = environment(os.Environ(), route, lease.Token, scratch)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return 1, errors.New("command could not be started")
	}
	return supervise(cmd, signals, execLimit)
}

// supervise waits for a started command. A signal or the time limit stops
// the command; otherwise its own exit status is passed on.
func supervise(cmd *exec.Cmd, signals <-chan os.Signal, limit time.Duration) (int, error) {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	var err error
	select {
	case err = <-done:
	case <-signals:
		cmd.Process.Kill()
		<-done
		return 130, errors.New("interrupted; the command was stopped")
	case <-timer.C:
		cmd.Process.Kill()
		<-done
		return 124, fmt.Errorf("the command ran longer than %d minutes; it was stopped", int(limit.Minutes()))
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		// The command's own status is passed on without comment.
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 1, errors.New("command failed to run")
	}
	return 0, nil
}
