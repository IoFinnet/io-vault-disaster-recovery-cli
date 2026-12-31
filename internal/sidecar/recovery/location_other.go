// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows

package recovery

// checkLocal accepts every path outside Windows: there a network share is mounted like any other
// directory and cannot be told apart by its path. The session refuses `//server/share` paths.
func checkLocal(string) error { return nil }
