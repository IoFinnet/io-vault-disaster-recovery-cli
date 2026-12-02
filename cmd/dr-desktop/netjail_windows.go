// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

// On Windows the spike relies on Windows Firewall outbound block rules for this executable and the
// WebView2 msedgewebview2.exe, installed by an elevated step (the CI workflow here; an installer in
// a release). Nothing to do at startup.
func enterNetworkJail() {}

// verifyNoNetwork requires TCP and UDP probes to fail. DNS is resolved by the DNS Client service,
// outside this process, so it is logged but cannot be blocked per process.
func verifyNoNetwork() error {
	return probeNetwork(false)
}
