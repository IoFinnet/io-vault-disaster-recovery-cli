// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package netjail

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

	// UDP has no handshake: a firewall drops a blocked datagram silently and the send still
	// succeeds (seen on Windows). So send a real DNS query and count it as a leak only if an
	// answer comes back.
	err := udpRoundTrip("8.8.8.8:53")
	if err == nil {
		leaks = append(leaks, "udp4")
	}
	log.Printf("probe udp4 8.8.8.8:53 (DNS query, needs a reply): %v", errText(err))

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

// dnsQueryExampleCom is a standard DNS query for example.com, type A.
var dnsQueryExampleCom = []byte{
	0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0x00, 0x01, 0x00, 0x01,
}

// udpRoundTrip sends a DNS query to addr and returns nil only if a reply arrives.
func udpRoundTrip(addr string) error {
	c, err := net.Dial("udp4", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Write(dnsQueryExampleCom); err != nil {
		return err
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	if n < 2 || buf[0] != 0x12 || buf[1] != 0x34 {
		return fmt.Errorf("unexpected reply")
	}
	return nil
}
