//go:build !linux

package policy

import "io"

func pinFile(string) (FileID, io.Closer, bool) { return FileID{}, nil, false }
