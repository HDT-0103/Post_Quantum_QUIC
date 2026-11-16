// server is a minimal quic-go server: it completes the handshake, then waits for
// the client to close. Set QLOGDIR to write one qlog file per connection.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
)

const alpn = "pqquic"

func main() {
	addr := flag.String("addr", "0.0.0.0:4433", "UDP listen address")
	certDir := flag.String("certdir", "certs/current", "directory with chain.pem and leaf.key")
	flag.Parse()

	cert, err := tls.LoadX509KeyPair(filepath.Join(*certDir, "chain.pem"), filepath.Join(*certDir, "leaf.key"))
	if err != nil {
		log.Fatalf("load cert: %v", err)
	}
	tlsConf := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		NextProtos:             []string{alpn},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true, // every handshake is a full handshake; keeps pcaps clean
	}
	conf := &quic.Config{Tracer: qlog.DefaultConnectionTracer} // no-op unless QLOGDIR is set

	ln, err := quic.ListenAddr(*addr, tlsConf, conf)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("listening on %s (chain %d certs)", *addr, len(cert.Certificate))

	for {
		conn, err := ln.Accept(ctx) // returns once the handshake has completed
		if err != nil {
			if ctx.Err() != nil {
				log.Print("shutting down")
				ln.Close()
				return
			}
			log.Printf("accept: %v", err)
			continue
		}
		go func() { <-conn.Context().Done() }()
	}
}
