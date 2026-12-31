// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"encoding/json"
	"errors"
	"fmt"
)

// DecodeError reports a failed json.Unmarshal of secret material without the decoder's own
// message. That message can quote the input: math/big puts the rejected text of a *big.Int into
// its error, a type error names the offending number, and a syntax error shows the character it
// stopped at. For a share that text is key material, and errors end up on screen, in the browser
// and in logs. What is kept is where the problem is, when the decoder reports it: the byte offset
// of a syntax or type error and the struct field of a type error. A value that a type decodes
// itself, such as a malformed *big.Int, comes back with neither, so only what is reported. what
// names the payload and, where known, the file, as in "invalid ECDSA .dr payload in `x.dr`".
func DecodeError(what string, err error) error {
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntaxErr):
		return fmt.Errorf("%s: malformed JSON at byte offset %d", what, syntaxErr.Offset)
	case errors.As(err, &typeErr) && typeErr.Field != "":
		return fmt.Errorf("%s: field %s has the wrong type at byte offset %d", what, typeErr.Field, typeErr.Offset)
	case errors.As(err, &typeErr):
		return fmt.Errorf("%s: a value has the wrong type at byte offset %d", what, typeErr.Offset)
	default:
		return fmt.Errorf("%s: a value could not be decoded", what)
	}
}
