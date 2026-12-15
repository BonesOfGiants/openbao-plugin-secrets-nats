package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	natsbackend "github.com/bonesofgiants/openbao-plugin-secrets-nats"
	"github.com/hashicorp/go-hclog"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/require"
)

// plugin is a plugin backend driven through logical requests, the same way
// OpenBao drives it.
type plugin struct {
	t       *testing.T
	backend logical.Backend
	storage logical.Storage
}

func newPlugin(t *testing.T) *plugin {
	t.Helper()

	config := logical.TestBackendConfig()
	config.System = logical.TestSystemView()
	config.StorageView = &logical.InmemStorage{}
	config.Logger = hclog.NewNullLogger()
	if os.Getenv("NATS_IT_DEBUG") != "" {
		config.Logger = hclog.New(&hclog.LoggerOptions{Level: hclog.Trace})
	}

	b, err := natsbackend.Factory(context.Background(), config)
	require.NoError(t, err)

	require.NoError(t, b.Initialize(context.Background(), &logical.InitializationRequest{
		Storage: config.StorageView,
	}))

	t.Cleanup(func() { b.Cleanup(context.Background()) })

	return &plugin{t: t, backend: b, storage: config.StorageView}
}

func (p *plugin) request(op logical.Operation, path string, data map[string]any) (*logical.Response, error) {
	p.t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	return p.backend.HandleRequest(context.Background(), &logical.Request{
		Operation: op,
		Path:      path,
		Storage:   p.storage,
		Data:      data,
	})
}

// must performs a request and fails the test on an error or error response.
func (p *plugin) must(op logical.Operation, path string, data map[string]any) *logical.Response {
	p.t.Helper()

	resp, err := p.request(op, path, data)
	require.NoError(p.t, err)
	if resp != nil {
		require.False(p.t, resp.IsError(), "error response for %s %s: %v", op, path, resp.Error())
	}

	return resp
}

func (p *plugin) write(path string, data map[string]any) *logical.Response {
	p.t.Helper()
	return p.must(logical.UpdateOperation, path, data)
}

func (p *plugin) read(path string, data map[string]any) *logical.Response {
	p.t.Helper()
	return p.must(logical.ReadOperation, path, data)
}

func (p *plugin) delete(path string) *logical.Response {
	p.t.Helper()
	return p.must(logical.DeleteOperation, path, nil)
}

// revoke revokes the lease of a creds response. The lease internal data is
// round-tripped through JSON, as OpenBao does when it persists leases.
func (p *plugin) revoke(credsResp *logical.Response) {
	p.t.Helper()

	raw, err := json.Marshal(credsResp.Secret)
	require.NoError(p.t, err)

	var secret logical.Secret
	require.NoError(p.t, json.Unmarshal(raw, &secret))

	resp, err := p.backend.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.RevokeOperation,
		Storage:   p.storage,
		Secret:    &secret,
	})
	require.NoError(p.t, err)
	if resp != nil {
		require.False(p.t, resp.IsError(), "error response revoking lease: %v", resp.Error())
	}
}

// accountSyncStatus returns the sync status of an account.
func (p *plugin) accountSyncStatus(op, acc string) map[string]any {
	p.t.Helper()

	resp := p.read(fmt.Sprintf("accounts/%s/%s", op, acc), nil)
	require.NotNil(p.t, resp, "account %q does not exist", acc)

	status := resp.Data["status"].(map[string]any)
	sync, ok := status["sync"].(map[string]any)
	require.True(p.t, ok, "account %q has no sync status", acc)

	return sync
}

// startNats starts an embedded NATS server in operator mode. The operator,
// system account and resolver preload come from the plugin's own
// generate-server-config output, in the NATS config format. extraConfig adds
// the resolver and any other settings.
func startNats(t *testing.T, p *plugin, op string, extraConfig string) *server.Server {
	t.Helper()

	resp := p.read("generate-server-config/"+op, map[string]any{
		"format":                   "nats",
		"include_resolver_preload": true,
	})
	config := resp.Data["config"].(string) + "\nlisten: 127.0.0.1:-1\n" + extraConfig

	dir := t.TempDir()
	configPath := filepath.Join(dir, "nats.conf")
	require.NoError(t, os.WriteFile(configPath, []byte(config), 0o600))

	opts, err := server.ProcessConfigFile(configPath)
	require.NoError(t, err, "invalid nats config:\n%s", config)
	opts.NoSigs = true
	opts.NoLog = os.Getenv("NATS_IT_DEBUG") == ""
	opts.Debug = !opts.NoLog

	s, err := server.NewServer(opts)
	require.NoError(t, err)
	if !opts.NoLog {
		s.ConfigureLogger()
	}

	go s.Start()
	t.Cleanup(func() {
		s.Shutdown()
		s.WaitForShutdown()
	})

	require.True(t, s.ReadyForConnections(10*time.Second), "nats server did not start")

	return s
}

// fullResolver is a resolver config that stores pushed account JWTs and
// accepts deletes.
func fullResolver(t *testing.T) string {
	return fmt.Sprintf("resolver: { type: full, dir: %q, allow_delete: true }\n", t.TempDir())
}

// connectUser connects to the server with plugin generated creds.
func connectUser(url string, creds *logical.Response, opts ...nats.Option) (*nats.Conn, error) {
	opts = append([]nats.Option{
		nats.UserJWTAndSeed(creds.Data["jwt"].(string), creds.Data["seed"].(string)),
		nats.MaxReconnects(0),
		nats.Timeout(2 * time.Second),
	}, opts...)

	return nats.Connect(url, opts...)
}

// requireRoundTrip checks that a message published on the connection is
// delivered back to it.
func requireRoundTrip(t *testing.T, nc *nats.Conn, subject string) {
	t.Helper()

	sub, err := nc.SubscribeSync(subject)
	require.NoError(t, err)
	defer sub.Unsubscribe()

	require.NoError(t, nc.Publish(subject, []byte("ping")))

	msg, err := sub.NextMsg(2 * time.Second)
	require.NoError(t, err)
	require.Equal(t, "ping", string(msg.Data))
}

// requireConnectFails checks that the creds are, or soon become, rejected.
func requireConnectFails(t *testing.T, url string, creds *logical.Response) {
	t.Helper()

	require.Eventually(t, func() bool {
		nc, err := connectUser(url, creds)
		if err != nil {
			return true
		}
		nc.Close()
		return false
	}, 5*time.Second, 100*time.Millisecond, "creds should be rejected")
}
