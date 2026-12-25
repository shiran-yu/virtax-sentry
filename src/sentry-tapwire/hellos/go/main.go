// TLS client with Go's crypto/tls: main ADDR NAME [groups]. Prints the bytes it got back.
// With the single argument "check" it is a server instead, see check.go.
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	if os.Args[1] == "check" {
		check()
		return
	}
	conf := &tls.Config{ServerName: os.Args[2], InsecureSkipVerify: true}
	if len(os.Args) > 3 && os.Args[3] == "x25519" {
		// Go orders the curves itself; without this it leads with P-384
		os.Setenv("GODEBUG", "tlsdemote256ecc=0")
		conf.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	}
	raw, err := net.DialTimeout("tcp", os.Args[1], 5*time.Second)
	if err != nil {
		fmt.Println("dial:", err)
		os.Exit(1)
	}
	raw.SetDeadline(time.Now().Add(6 * time.Second))
	c := tls.Client(raw, conf)
	if err := c.Handshake(); err != nil {
		fmt.Println("handshake:", err)
		os.Exit(1)
	}
	body := strings.Repeat("x", 20000)
	fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: %s\r\nX-Fill: %s\r\n\r\n", os.Args[2], body)
	n, _ := io.Copy(io.Discard, c)
	fmt.Println("read", n)
	if n == 0 {
		os.Exit(1)
	}
}
