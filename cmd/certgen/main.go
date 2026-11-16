// certgen writes a padded ECDSA chain into -out and prints its sizes as JSON.
//
//	certgen -out certs/pad_4096 -pad 4096
//	certgen -out certs/x -target-auth 10500   # search pad so auth bytes ≈ target
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"path/filepath"

	"pqquic/internal/certgen"
)

func main() {
	out := flag.String("out", "certs/current", "output directory")
	pad := flag.Int("pad", 0, "padding bytes in the leaf extension")
	target := flag.Int("target-auth", 0, "if > 0, choose pad so Certificate+CertificateVerify bytes ≈ this value")
	flag.Parse()

	p := *pad
	if *target > 0 {
		base, err := certgen.Generate(filepath.Join(os.TempDir(), "pqquic-probe"), 0)
		if err != nil {
			log.Fatal(err)
		}
		// Padding adds pad bytes of content plus a few bytes of DER length
		// overhead, so a direct difference lands within a handful of bytes.
		p = max(0, *target-base.AuthBytesEst-8)
	}
	s, err := certgen.Generate(*out, p)
	if err != nil {
		log.Fatal(err)
	}
	// Correct for DER length-prefix growth; ECDSA signatures vary by ±1-2 bytes,
	// so a couple of passes land within a few bytes of the target.
	for i := 0; *target > 0 && i < 3 && s.AuthBytesEst != *target; i++ {
		p = max(0, p+*target-s.AuthBytesEst)
		if s, err = certgen.Generate(*out, p); err != nil {
			log.Fatal(err)
		}
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "sizes.json"), append(b, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
	os.Stdout.Write(append(b, '\n'))
}
