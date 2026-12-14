// Command acc-apikey writes an API key for the acceptance tests by signing
// in to a gateway with the admin's SSH key. The key is written only to the
// output file; it is never printed.
//
//	go run ./scripts/acc-apikey http://localhost:8080 ~/keys/admin-key /tmp/acc.key
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
	"golang.org/x/crypto/ssh"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: acc-apikey <gateway-url> <admin-private-key> <output-file>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(url, keyPath, outPath string) error {
	pem, err := os.ReadFile(keyPath) //nolint:gosec // the operator names the key file on the command line
	if err != nil {
		return err
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return err
	}
	client, err := sdk.NewClient(url)
	if err != nil {
		return err
	}
	res, err := client.LoginWithSSHKey(context.Background(), "admin", signer, "")
	if err != nil {
		return err
	}
	// The operator names the output path on the command line.
	return os.WriteFile(filepath.Clean(outPath), []byte(res.APIKey), 0o600) //nolint:gosec
}
