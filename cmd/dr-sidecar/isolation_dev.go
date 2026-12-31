// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build devunisolated

package main

// allowUnisolated lets a development build run without network isolation. Only
// desktop/scripts/build-sidecar.mjs builds with the devunisolated tag; a release never does.
const allowUnisolated = true
