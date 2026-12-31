// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows

package ui

// inputTTYName is the terminal Bubble Tea reads when stdin is redirected.
const inputTTYName = "/dev/tty"
