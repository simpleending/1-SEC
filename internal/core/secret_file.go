package core

import (
	"bytes"
	"errors"
	"io"
)

// ErrSecretFileOpen says that accounts other than this one and the
// administrators can read or change a file that holds a secret.
var ErrSecretFileOpen = errors.New("other accounts can read or change this file")

// ReadSecretFile returns a secret that stands alone in a file, without the end
// of its line. The file is refused when it is a link, when it is longer than
// most, and when other accounts can read or change it.
func ReadSecretFile(path string, most int64) ([]byte, error) {
	file, err := openSecretFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("this is not a regular file")
	}
	if err := onlyForUs(file, info, path); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, most+3))
	if err != nil {
		clear(data)
		return nil, err
	}
	secret := bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	if len(secret) == 0 || int64(len(secret)) > most {
		clear(data)
		return nil, errors.New("this file is empty or too long for a key")
	}
	return secret, nil
}
