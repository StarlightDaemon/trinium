// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"fmt"
	"io"
)

// The independent final helper closes the chain even if the client executable
// cannot launch. It handles get only, so approve/reject have no side effects.
func WriteGitConfig(w io.Writer, routes []Route) {
	fmt.Fprintln(w, "# BEGIN Trinium managed contexts")
	counts := map[string]int{}
	for _, r := range routes {
		counts[r.Host+"/"+r.Path]++
	}
	for _, r := range routes {
		key := r.Host + "/" + r.Path
		if counts[key] == 0 {
			continue
		}
		fmt.Fprintf(w, "[credential \"https://%s\"]\n", key)
		fmt.Fprintln(w, "    useHttpPath = true")
		if counts[key] == 1 {
			fmt.Fprintln(w, "    username =", r.Username)
		}
		fmt.Fprintln(w, "    helper =")
		fmt.Fprintln(w, "    helper = trinium")
		fmt.Fprintln(w, `    helper = "!f() { if test \"$1\" = get; then echo quit=true; fi; }; f"`)
		fmt.Fprintf(w, "[http \"https://%s\"]\n    followRedirects = false\n    sslVerify = true\n    extraHeader =\n", key)
		if r.Split() {
			// Git then pushes through an address the helper can tell apart.
			fmt.Fprintf(w, "[url \"https://%s@%s\"]\n    pushInsteadOf = https://%s\n", PushUser, key, key)
		}
		counts[key] = 0
	}
	fmt.Fprintln(w, "# END Trinium managed contexts")
}
