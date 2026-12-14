// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"errors"
	"fmt"
	"github.com/StarlightDaemon/trinium/internal/client"
	"io"
	"os"
)

func get(in io.Reader) (string, string, error) {
	q, err := client.Parse(in)
	if err != nil {
		return "", "", err
	}
	dir, err := client.Directory()
	if err != nil {
		return "", "", err
	}
	cfg, err := client.Load(dir)
	if err != nil {
		return "", "", err
	}
	route, err := cfg.Match(q)
	if err != nil {
		return "", "", err
	}
	var password string
	if route.App() {
		if route, err = route.Pin(os.Getenv("TRINIUM_LEVEL")); err != nil {
			return "", "", err
		}
		password, err = client.Mint(dir, cfg, route)
	} else {
		password, err = client.Retrieve(dir, cfg, route)
	}
	return route.Username, password, err
}
func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "get":
		user, password, err := get(os.Stdin)
		if err != nil {
			// Git continues on an ordinary helper error. quit=true terminates the chain.
			fmt.Print("quit=true\n\n")
			for _, safe := range []error{client.BadConfig, client.ErrContext, client.ErrIdentity, client.ErrBackend, client.ErrRecord, client.ErrDenied} {
				if errors.Is(err, safe) {
					fmt.Fprintln(os.Stderr, "trinium:", safe)
					break
				}
			}
			return
		}
		fmt.Printf("username=%s\npassword=%s\n\n", user, password)
	case "store", "erase":
		// Consume bounded protocol input without retaining it.
		io.Copy(io.Discard, io.LimitReader(os.Stdin, 65536))
	case "capability":
		return
	default:
		os.Exit(2)
	}
}
