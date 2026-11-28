package nfs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"

	"github.com/go-git/go-billy/v5"
	"github.com/willscott/go-nfs-client/nfs/xdr"
)

// brig: upstream v0.0.4 read LINK3args as a symlink request (diropargs3,
// sattr3, path), so every LINK failed to decode. This follows RFC 1813
// 3.3.15: LINK3args is { nfs_fh3 file; diropargs3 link; }, and both the
// success and failure replies carry post_op_attr file_attributes then
// wcc_data linkdir_wcc.

// linkErrorBody is an absent post_op_attr then an empty wcc_data.
var linkErrorBody = [12]byte{}

func onLink(ctx context.Context, w *response, userHandle Handler) error {
	w.errorFmt = errFormatterWithBody(linkErrorBody[:])
	fileHandle, err := xdr.ReadOpaque(w.req.Body)
	if err != nil {
		return &NFSStatusError{NFSStatusInval, err}
	}
	obj := DirOpArg{}
	if err := xdr.Read(w.req.Body, &obj); err != nil {
		return &NFSStatusError{NFSStatusInval, err}
	}

	fs, filePath, err := userHandle.FromHandle(fileHandle)
	if err != nil {
		return &NFSStatusError{NFSStatusStale, err}
	}
	fs2, dirPath, err := userHandle.FromHandle(obj.Handle)
	if err != nil {
		return &NFSStatusError{NFSStatusStale, err}
	}
	if !reflect.DeepEqual(fs, fs2) {
		return &NFSStatusError{NFSStatusXDev, os.ErrInvalid}
	}
	if !billy.CapabilityCheck(fs, billy.WriteCapability) {
		return &NFSStatusError{NFSStatusROFS, os.ErrPermission}
	}
	if len(string(obj.Filename)) > PathNameMax {
		return &NFSStatusError{NFSStatusNameTooLong, os.ErrInvalid}
	}

	src := fs.Join(filePath...)
	if s, err := fs.Lstat(src); err != nil {
		return &NFSStatusError{NFSStatusStale, err}
	} else if s.IsDir() {
		return &NFSStatusError{NFSStatusIsDir, os.ErrInvalid}
	}
	newPath := append(append([]string{}, dirPath...), string(obj.Filename))
	newFilePath := fs.Join(newPath...)
	if _, err := fs.Lstat(newFilePath); err == nil {
		return &NFSStatusError{NFSStatusExist, os.ErrExist}
	}
	if s, err := fs.Stat(fs.Join(dirPath...)); err != nil {
		return &NFSStatusError{NFSStatusAccess, err}
	} else if !s.IsDir() {
		return &NFSStatusError{NFSStatusNotDir, nil}
	}

	cos, ok := userHandle.Change(fs).(UnixChange)
	if !ok {
		return &NFSStatusError{NFSStatusNotSupp, os.ErrInvalid}
	}
	if err := cos.Link(src, newFilePath); err != nil {
		switch {
		case errors.Is(err, os.ErrExist):
			return &NFSStatusError{NFSStatusExist, err}
		case errors.Is(err, os.ErrNotExist):
			return &NFSStatusError{NFSStatusNoEnt, err}
		default:
			return &NFSStatusError{NFSStatusAccess, err}
		}
	}
	// Record the new name against the file's handle.
	_ = userHandle.ToHandle(fs, newPath)

	writer := bytes.NewBuffer([]byte{})
	if err := xdr.Write(writer, uint32(NFSStatusOk)); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}
	if err := WritePostOpAttrs(writer, tryStat(fs, newPath)); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}
	if err := WriteWcc(writer, nil, tryStat(fs, dirPath)); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}
	if err := w.Write(writer.Bytes()); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}
	return nil
}
