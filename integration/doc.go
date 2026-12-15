// Package integration runs the plugin against a real, embedded NATS server.
//
// It is a separate module so that the NATS server and its dependencies stay
// out of the plugin's own module and vendor directory. Run it with
// `make test-integration`, or `go test ./...` from this directory.
package integration
