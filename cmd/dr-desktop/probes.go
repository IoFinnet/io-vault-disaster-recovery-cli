// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

// probeNetwork tries to reach the outside over TCP (IPv4 and IPv6), UDP and DNS, logs each result,
// and returns an error if any of them got through. dnsMustFail is false on Windows, where name
// resolution runs in the system DNS Client service rather than in this process, so a per-process
// block cannot stop it (spike finding to record in the ADR).
func probeNetwork(dnsMustFail bool) error {
	var leaks []string
	d := net.Dialer{Timeout: 3 * time.Second}
	for _, p := range []struct{ network, addr string }{
		{"tcp4", "1.1.1.1:443"},
		{"tcp6", "[2606:4700:4700::1111]:443"},
	} {
		c, err := d.Dial(p.network, p.addr)
		if err == nil {
			c.Close()
			leaks = append(leaks, p.network)
		}
		log.Printf("probe %s %s: %v", p.network, p.addr, errText(err))
	}

	// A UDP "connect" only needs a route; the write is what a firewall rule refuses.
	c, err := net.Dial("udp4", "8.8.8.8:53")
	if err == nil {
		_, err = c.Write([]byte{0})
		c.Close()
		if err == nil {
			leaks = append(leaks, "udp4")
		}
	}
	log.Printf("probe udp4 8.8.8.8:53: %v", errText(err))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, "example.com")
	log.Printf("probe dns example.com: %v %v", errText(err), addrs)
	if err == nil && dnsMustFail {
		leaks = append(leaks, "dns")
	}

	if len(leaks) > 0 {
		return fmt.Errorf("network reachable: %s", strings.Join(leaks, ", "))
	}
	return nil
}

func errText(err error) string {
	if err == nil {
		return "SUCCEEDED"
	}
	return "blocked (" + err.Error() + ")"
}
