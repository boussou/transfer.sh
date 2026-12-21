/*
The MIT License (MIT)

Copyright (c) 2020- Andrea Spacca and Stefan Benten.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

package server

import (
	cryptoRand "crypto/rand"
	"strings"
)

const (
	// SYMBOLS characters used for short-urls
	SYMBOLS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

// maxRandomByte is the largest random byte that maps uniformly onto SYMBOLS.
// 256 is not a multiple of len(SYMBOLS), so bytes at or above this value are
// redrawn instead of being folded with a modulo, which would favor the first
// characters of the alphabet.
const maxRandomByte = 256 - (256 % len(SYMBOLS))

// token generates a token of the given length from the cryptographic random
// number generator. Upload and deletion tokens guard access to uploaded
// files, so they must be unpredictable, and they are generated from handler
// goroutines, so they must not share any state.
func token(length int) string {
	if length <= 0 {
		return ""
	}

	var builder strings.Builder
	builder.Grow(length)

	// Read in chunks and redraw the biased tail bytes. One chunk of twice
	// the wanted length is almost always enough (every byte is accepted with
	// a ~97% chance), and the loop refills if it is not.
	buf := make([]byte, 2*length)
	for builder.Len() < length {
		if _, err := cryptoRand.Read(buf); err != nil {
			// crypto/rand does not fail in practice; a failure here means
			// the system entropy source is broken and no token can be
			// trusted, so stop rather than serve weak ones.
			panic("cannot read cryptographic random bytes")
		}
		for _, b := range buf {
			if int(b) >= maxRandomByte {
				continue
			}
			builder.WriteByte(SYMBOLS[int(b)%len(SYMBOLS)])
			if builder.Len() == length {
				break
			}
		}
	}

	return builder.String()
}
