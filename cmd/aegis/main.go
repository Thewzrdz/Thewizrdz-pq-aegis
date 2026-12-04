// Command aegis is the Thewizrdz-pq-aegis command line tool.
package main

import (
	"os"

	"github.com/Thewzrdz/Thewizrdz-pq-aegis/cmd/aegis/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
