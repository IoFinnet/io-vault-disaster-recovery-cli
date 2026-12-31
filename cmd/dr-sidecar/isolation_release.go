// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !devunisolated

package main

// allowUnisolated is false in every build but a development one (isolation_dev.go).
const allowUnisolated = false
