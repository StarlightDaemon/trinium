// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/StarlightDaemon/trinium/internal/client"
)

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("expected enroll, csr, protect-approle, git-config, policy, routes, request, access, wait, doctor or exec")
	}
	dir, err := client.Directory()
	if err != nil {
		return err
	}
	switch args[0] {
	case "csr":
		if len(args) != 2 {
			return errors.New("csr requires the requested certificate name")
		}
		csr, err := client.ExistingCSR(dir, args[1])
		if err != nil {
			return errors.New("unable to sign request with protected identity")
		}
		_, err = os.Stdout.Write(csr)
		return err
	case "enroll", "protect-approle":
		if os.MkdirAll(dir, 0700) != nil {
			return errors.New("cannot create profile directory")
		}
		if args[0] == "enroll" && len(args) == 2 {
			csr, err := client.Enroll(dir, args[1])
			if err != nil {
				return errors.New("enrollment failed; check OS protection and existing identity.enc")
			}
			_, err = os.Stdout.Write(csr)
			return err
		}
		if args[0] == "protect-approle" && len(args) == 1 {
			if st, err := os.Stdin.Stat(); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
				return errors.New("supply SecretID through a protected pipe")
			}
			b, err := io.ReadAll(io.LimitReader(os.Stdin, 8193))
			defer clear(b)
			if err != nil || len(b) > 8192 {
				return errors.New("invalid SecretID")
			}
			for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
				b = b[:len(b)-1]
			}
			for _, v := range b {
				if v < 33 || v > 126 {
					return errors.New("invalid SecretID")
				}
			}
			if client.Protect(dir, b) != nil {
				return errors.New("identity protection failed")
			}
			return nil
		}
	case "policy", "routes", "git-config":
		if len(args) != 1 {
			return errors.New("unexpected arguments")
		}
		cfg, err := client.Load(dir)
		if err != nil {
			return err
		}
		if args[0] == "git-config" {
			out := bufio.NewWriter(os.Stdout)
			client.WriteGitConfig(out, cfg.Routes)
			return out.Flush()
		}
		if args[0] == "policy" {
			_, err := fmt.Print(cfg.Policy())
			return err
		}
		// PAT routes carry a KV key. App routes carry their mount and the
		// permission set name for every access level instead.
		type entry struct {
			Key      string            `json:"key,omitempty"`
			Username string            `json:"username"`
			Type     string            `json:"type"`
			Host     string            `json:"host"`
			Path     string            `json:"path"`
			Mount    string            `json:"mount,omitempty"`
			Sets     map[string]string `json:"sets,omitempty"`
			Standing []string          `json:"standing,omitempty"`
			Fetch    []string          `json:"fetch,omitempty"`
			Api      []string          `json:"api,omitempty"`
		}
		routes := make([]entry, 0, len(cfg.Routes))
		for _, r := range cfg.Routes {
			e := entry{Username: r.Username, Type: "pat", Host: r.Host, Path: r.Path}
			if r.App() {
				e.Type, e.Mount, e.Standing, e.Fetch, e.Api, e.Sets = "app", r.Mount(), r.Standing, r.Fetch, r.Api, map[string]string{}
				for _, lv := range r.Levels() {
					e.Sets[lv] = r.SetName(lv)
				}
			} else {
				e.Key = r.Key()
			}
			routes = append(routes, e)
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Address string  `json:"address"`
			Role    string  `json:"role"`
			Auth    string  `json:"auth"`
			Grant   string  `json:"grant_policy"`
			Routes  []entry `json:"routes"`
		}{cfg.Address, cfg.Role, cfg.Auth, cfg.GrantPolicy(), routes})
	case "request":
		wait := len(args) > 1 && args[1] == "--wait"
		if wait {
			args = args[1:]
		}
		if len(args) < 4 {
			return errors.New("request [--wait] requires a route index, access level and duration such as 30m or 2h, then an optional reason")
		}
		cfg, err := client.Load(dir)
		if err != nil {
			return err
		}
		index, err := strconv.Atoi(args[1])
		minutes, ok := duration(args[3])
		if err != nil || !ok || index < 0 || index >= len(cfg.Routes) {
			return errors.New("route index or duration invalid; give 5 minutes to 24 hours as minutes (30m) or hours (2h)")
		}
		ask, err := client.NewAsk(cfg.Routes[index], args[2], minutes, strings.Join(args[4:], " "))
		if err != nil {
			return errors.New("request refused: use an app route, a configured level, 5 minutes to 24 hours and a plain ASCII reason of at most 200 characters")
		}
		id, err := client.Request(dir, cfg, ask)
		if err != nil {
			return err
		}
		fmt.Printf("Request %s filed for role %s: %s on %s/%s for %s.\n", id, cfg.Role, ask.Level, ask.Host, ask.Path, span(ask.Minutes))
		fmt.Printf("Nothing is granted until the operator approves it:\n  python3 scripts/grants.py approve %s %s\n", cfg.Role, id)
		if wait {
			return await(dir, cfg, index, ask.Level, 15)
		}
		fmt.Println("Check the result with: triniumctl access")
		return nil
	case "wait":
		if len(args) != 3 && len(args) != 4 {
			return errors.New("wait requires a route index and access level, then optional minutes to wait (default 15, at most 120)")
		}
		cfg, err := client.Load(dir)
		if err != nil {
			return err
		}
		index, err := strconv.Atoi(args[1])
		limit := 15
		if len(args) == 4 {
			var lerr error
			if limit, lerr = strconv.Atoi(args[3]); lerr != nil || limit < 1 || limit > 120 {
				return errors.New("minutes to wait must be 1 to 120")
			}
		}
		if err != nil || index < 0 || index >= len(cfg.Routes) {
			return errors.New("route index invalid")
		}
		return await(dir, cfg, index, args[2], limit)
	case "doctor":
		if len(args) != 1 {
			return errors.New("unexpected arguments")
		}
		checks := client.Doctor(dir)
		if _, err := exec.LookPath("git-credential-trinium"); err != nil {
			checks = append(checks, client.Check{Name: "helper", Status: "FAIL", Detail: "git-credential-trinium is not on this process's PATH, so Git cannot run it"})
		} else {
			checks = append(checks, client.Check{Name: "helper", Status: "ok", Detail: "git-credential-trinium is on PATH"})
		}
		failed := false
		for _, c := range checks {
			fmt.Printf("%-4s %-11s %s\n", c.Status, c.Name, c.Detail)
			failed = failed || c.Status == "FAIL"
		}
		if failed {
			return errors.New("one or more checks failed")
		}
		return nil
	case "access":
		if len(args) != 1 {
			return errors.New("unexpected arguments")
		}
		cfg, err := client.Load(dir)
		if err != nil {
			return err
		}
		grants, err := client.Access(dir, cfg)
		if err != nil {
			return err
		}
		for _, g := range grants {
			state := "not granted"
			if g.Granted {
				state = "granted"
			}
			r := cfg.Routes[g.Route]
			fmt.Printf("%d %s/%s %s: %s\n", g.Route, r.Host, r.Path, g.Level, state)
		}
		return nil
	}
	return errors.New("invalid command or arguments")
}

// duration reads minutes as 30m, hours as 2h, or a bare number of hours.
func duration(text string) (int, bool) {
	scale := 60
	switch {
	case strings.HasSuffix(text, "m"):
		scale, text = 1, strings.TrimSuffix(text, "m")
	case strings.HasSuffix(text, "h"):
		text = strings.TrimSuffix(text, "h")
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > client.MaxMinutes || strconv.Itoa(n) != text || n*scale < client.MinMinutes || n*scale > client.MaxMinutes {
		return 0, false
	}
	return n * scale, true
}

func span(minutes int) string {
	if minutes%60 == 0 {
		return fmt.Sprintf("%d hour(s)", minutes/60)
	}
	return fmt.Sprintf("%d minute(s)", minutes)
}

// await polls until the level is granted. Each poll is one short session.
func await(dir string, cfg client.Config, index int, level string, minutes int) error {
	found := false
	for _, lv := range cfg.Routes[index].Levels() {
		found = found || lv == level
	}
	if !found {
		return errors.New("that level is not configured for the route")
	}
	deadline := time.Now().Add(time.Duration(minutes) * time.Minute)
	fmt.Printf("Waiting up to %d minute(s) for approval.\n", minutes)
	for {
		grants, err := client.Access(dir, cfg)
		if err != nil {
			return err
		}
		for _, g := range grants {
			if g.Route == index && g.Level == level && g.Granted {
				fmt.Println("Granted. Git can use it now.")
				return nil
			}
		}
		left := time.Until(deadline)
		if left <= 0 {
			return errors.New("not approved in time; the request stays pending for the operator")
		}
		time.Sleep(min(left, 15*time.Second))
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "exec" {
		dir, err := client.Directory()
		code := 1
		if err == nil {
			// execute returns before this exits, so its cleanup has run.
			code, err = execute(dir, os.Args[2:])
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "triniumctl:", err)
		}
		if code < 0 || code > 255 {
			code = 1
		}
		os.Exit(code)
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "triniumctl:", err)
		os.Exit(1)
	}
}
