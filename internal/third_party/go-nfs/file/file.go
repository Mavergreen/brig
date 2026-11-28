package file

import "os"

type FileInfo struct {
	Nlink  uint32
	UID    uint32
	GID    uint32
	Major  uint32
	Minor  uint32
	Fileid uint64
	Dev    uint64 // brig: with Fileid, the key of a file handle
}

// GetInfo extracts some non-standardized items from the result of a Stat call.
func GetInfo(fi os.FileInfo) *FileInfo {
	sys := fi.Sys()
	switch v := sys.(type) {
	case FileInfo:
		return &v
	case *FileInfo:
		return v
	default:
		return getOSFileInfo(fi)
	}
}
