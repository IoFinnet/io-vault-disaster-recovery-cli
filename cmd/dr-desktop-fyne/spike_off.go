// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !spike

package main

import "fyne.io/fyne/v2"

// Without the "spike" tag there is no way to skip isolation or run the selftest.

func spikeSkipIsolation() bool { return false }

func spikeOnShow(fyne.App, *recoveryUI) {}
