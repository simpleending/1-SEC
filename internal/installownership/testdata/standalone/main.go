// A local version-only fixture. No 1-SEC packages or external dependencies.
package main

import (
	"fmt"
	"io"
	"os"
)

var version = "unset"

func main() {
	fmt.Println("1sec", version)
	if len(os.Args) == 1 {
		_, _ = io.Copy(io.Discard, os.Stdin)
	}
}
