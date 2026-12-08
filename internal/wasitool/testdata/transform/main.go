// Byte-stream fixture for the real Wasmtime qualification.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
)

func main() {
	if len(os.Environ()) != 0 {
		os.Exit(11)
	}
	if _, err := os.Open("/workspace"); err == nil {
		os.Exit(12)
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "reject":
			fmt.Fprint(os.Stdout, "partial")
			os.Exit(7)
		case "spin":
			for {
			}
		case "flood":
			b := make([]byte, 64<<10)
			for {
				if _, err := os.Stdout.Write(b); err != nil {
					os.Exit(8)
				}
			}
		}
	}
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(13)
	}
	fmt.Fprint(os.Stderr, "formatted\n")
	_, _ = os.Stdout.Write(bytes.ToUpper(input))
}
