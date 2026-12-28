package vault

import "os"

// ownedByMe: lmice.exe has no GUI that proves itself (no micedale on a
// PC), so no proof file counts.
func ownedByMe(os.FileInfo) bool { return false }

// holdPrivately: nothing to set on Windows.
func holdPrivately() {}
