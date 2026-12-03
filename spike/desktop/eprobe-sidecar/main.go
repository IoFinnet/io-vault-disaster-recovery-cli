// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Command eprobe-sidecar is a BONY-3613 spike stand-in for the Go recovery code running as Electron's
// sidecar process. It answers one request on stdin with its pid and whether it can reach the
// network, then stays up until stdin closes so the runner can inspect it. It talks over stdio only:
// no sockets, no listener.
package main

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	in := bufio.NewReader(os.Stdin)
	req, _ := in.ReadString('\n')

	tcp := "CONNECTED"
	if c, err := net.DialTimeout("tcp", "1.1.1.1:443", 5*time.Second); err != nil {
		tcp = "blocked (" + err.Error() + ")"
	} else {
		_ = c.Close()
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"pid":  os.Getpid(),
		"echo": strings.TrimSpace(req),
		"tcp":  tcp,
	})

	// Stay up until Electron closes our stdin.
	_, _ = in.ReadString('\n')
}
