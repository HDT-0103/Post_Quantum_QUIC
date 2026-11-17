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
	"sync"
	"syscall"
	"time"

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

	var (
		mu    sync.Mutex
		conns []*quic.Conn
	)
	for {
		conn, err := ln.Accept(ctx) // returns once the handshake has completed
		if err != nil {
			if ctx.Err() != nil {
				shutdown(ln, &mu, conns)
				return
			}
			log.Printf("accept: %v", err)
			continue
		}
		mu.Lock()
		conns = append(conns, conn)
		mu.Unlock()
	}
}

// shutdown closes every connection and waits for it to finish, so that each
// connection's qlog is flushed: a qlog is written through a buffer that is only
// flushed when the connection's run loop ends (under loss a connection may still
// be open when the runner stops the server).
func shutdown(ln *quic.Listener, mu *sync.Mutex, conns []*quic.Conn) {
	log.Print("shutting down")
	mu.Lock()
	defer mu.Unlock()
	for _, c := range conns {
		c.CloseWithError(0, "server shutdown")
	}
	deadline := time.After(2 * time.Second)
	for _, c := range conns {
		select {
		case <-c.Context().Done():
		case <-deadline:
		}
	}
	ln.Close() // also closes connections still in the handshake
	time.Sleep(200 * time.Millisecond)
}
