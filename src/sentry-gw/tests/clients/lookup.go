// Prints what Go's own resolver makes of a name: addresses, or "none".
package main

import (
	"fmt"
	"net"
	"os"
	"strings"
)

func main() {
	found, err := net.LookupHost(os.Args[1])
	if err != nil {
		fmt.Println("none")
		fmt.Fprintln(os.Stderr, err)
		return
	}
	fmt.Println(strings.Join(found, " "))
}
