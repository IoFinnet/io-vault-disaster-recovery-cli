// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build unix && !linux

package secret

// setNonDumpable has no portable equivalent outside Linux; RLIMIT_CORE is what applies there.
func setNonDumpable() error { return nil }
