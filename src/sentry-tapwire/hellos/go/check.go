package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// pipe gives a TLS server a fixed input and throws its output away.
type pipe struct {
	net.Conn
	in *bytes.Reader
}

func (p pipe) Read(b []byte) (int, error)       { return p.in.Read(b) }
func (p pipe) Write(b []byte) (int, error)      { return len(b), nil }
func (p pipe) Close() error                     { return nil }
func (p pipe) SetDeadline(time.Time) error      { return nil }
func (p pipe) SetReadDeadline(time.Time) error  { return nil }
func (p pipe) SetWriteDeadline(time.Time) error { return nil }

// check prints, for every line of streams.jsonl on stdin, the names Go's server reads from the stream and the
// error it ends with. Go asks GetConfigForClient about the first hello only: of a second one after a
// HelloRetryRequest the error tells whether Go took it.
func check() {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	for {
		line, err := in.ReadBytes('\n')
		if err == io.EOF {
			return
		}
		var c struct {
			Stream string
			Retry  bool
		}
		if json.Unmarshal(line, &c) != nil {
			panic("bad line")
		}
		b, _ := hex.DecodeString(c.Stream)
		names := []string{}
		conf := &tls.Config{Certificates: []tls.Certificate{cert}}
		conf.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			names = append(names, strings.ToLower(h.ServerName))
			return nil, nil
		}
		if c.Retry {
			conf.CurvePreferences = []tls.CurveID{tls.CurveP384}
		}
		s := tls.Server(pipe{in: bytes.NewReader(b)}, conf)
		err = s.Handshake()
		j, _ := json.Marshal(map[string]any{"names": names, "error": fmt.Sprint(err)})
		fmt.Println(string(j))
	}
}
