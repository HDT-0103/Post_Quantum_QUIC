// client dials the server -n times and prints one JSON line per handshake.
// Every run uses a fresh UDP socket and TLS config (no session resumption, no
// 0-RTT), so each line is an independent full handshake.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"

	"pqquic/internal/certgen"
)

const alpn = "pqquic"

// Groups mirror the two key-exchange configurations in the proposal.
// K2 offers X25519 as well, like Chrome/Firefox/Go defaults (two key shares).
var groups = map[string][]tls.CurveID{
	"x25519": {tls.X25519},                       // K1
	"mlkem":  {tls.X25519MLKEM768, tls.X25519}, // K2
}

type result struct {
	Run         int     `json:"run"`
	Group       string  `json:"group"`
	Negotiated  string  `json:"negotiated,omitempty"`
	ODCID       string  `json:"odcid"` // names the qlog files: <odcid>_client.sqlog / <odcid>_server.sqlog
	HandshakeMs float64 `json:"handshake_ms"`
	Err         string  `json:"err,omitempty"`
	Start       string  `json:"start"`
}

func main() {
	addr := flag.String("addr", "10.10.0.2:4433", "server address")
	caFile := flag.String("ca", "certs/current/root.pem", "root CA PEM")
	group := flag.String("group", "x25519", "key exchange: x25519 | mlkem")
	n := flag.Int("n", 1, "number of handshakes")
	timeout := flag.Duration("timeout", 15*time.Second, "per-handshake timeout")
	gap := flag.Duration("gap", 50*time.Millisecond, "pause between handshakes")
	flag.Parse()

	curves, ok := groups[*group]
	if !ok {
		log.Fatalf("unknown -group %q", *group)
	}
	pem, err := os.ReadFile(*caFile)
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatal("no certs in CA file")
	}

	enc := json.NewEncoder(os.Stdout)
	failures := 0
	for i := 0; i < *n; i++ {
		tlsConf := &tls.Config{
			RootCAs:          roots,
			ServerName:       certgen.ServerName,
			NextProtos:       []string{alpn},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: curves,
		}
		r := result{Run: i, Group: *group}
		qconf := &quic.Config{
			Tracer: func(ctx context.Context, isClient bool, id quic.ConnectionID) qlogwriter.Trace {
				r.ODCID = id.String()
				return qlog.DefaultConnectionTracer(ctx, isClient, id)
			},
			HandshakeIdleTimeout: *timeout,
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		r.Start = time.Now().UTC().Format(time.RFC3339Nano)
		t0 := time.Now()
		conn, err := quic.DialAddr(ctx, *addr, tlsConf, qconf) // returns when the handshake is complete
		r.HandshakeMs = float64(time.Since(t0).Microseconds()) / 1000
		if err != nil {
			r.Err = err.Error()
			failures++
		} else {
			r.Negotiated = conn.ConnectionState().TLS.CurveID.String()
			conn.CloseWithError(0, "")
		}
		cancel()
		if err := enc.Encode(r); err != nil {
			log.Fatal(err)
		}
		time.Sleep(*gap)
	}
	if failures > 0 {
		fmt.Fprintf(os.Stderr, "%d/%d handshakes failed\n", failures, *n)
		os.Exit(1)
	}
}
