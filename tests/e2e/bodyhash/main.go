// bodyhash answers with the length and SHA-256 of the request body it
// received, so tests can prove the WAF hands the backend the body unchanged.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
)

func main() {
	http.HandleFunc("/", func(rw http.ResponseWriter, req *http.Request) {
		h := sha256.New()
		n, err := io.Copy(h, req.Body)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}
		fmt.Fprintf(rw, "%d %s\n", n, hex.EncodeToString(h.Sum(nil)))
	})
	log.Fatal(http.ListenAndServe(":80", nil))
}
