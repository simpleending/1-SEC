//go:build ignore

// qr_dump reads each picture in a folder with the QR reader of 1-SEC and
// prints what it found. Started by qr_codes.py.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/1sec-project/1sec/internal/qrread"
)

func main() {
	entries, err := os.ReadDir(os.Args[1])
	if err != nil {
		panic(err)
	}
	type result struct {
		Texts    []string `json:"texts"`
		Complete bool     `json:"complete"`
		Millis   int64    `json:"ms"`
	}
	all := map[string]result{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(os.Args[1], entry.Name()))
		if err != nil {
			panic(err)
		}
		start := time.Now()
		var reader qrread.Reader
		texts, complete := reader.Read(data)
		all[entry.Name()] = result{texts, complete, time.Since(start).Milliseconds()}
	}
	out, err := json.Marshal(all)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(out))
}
