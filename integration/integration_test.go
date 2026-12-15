package integration

import (
	"fmt"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const op = "op"

var userClaims = map[string]any{
	"pub": map[string]any{"allow": []string{"app.>"}},
	"sub": map[string]any{"allow": []string{"app.>", "_INBOX.>"}},
}

// setupFullResolver starts a plugin operator, a NATS server with a full
// resolver for it, and the account server connecting the two.
func setupFullResolver(t *testing.T) (*plugin, string) {
	t.Helper()

	p := newPlugin(t)
	p.write("operators/"+op, nil)

	s := startNats(t, p, op, fullResolver(t))
	url := s.ClientURL()

	resp := p.write("account-servers/"+op, map[string]any{
		"servers": []string{url},
	})
	require.Empty(t, resp.Warnings, "initial sync should succeed")

	status := p.read("account-servers/"+op, nil).Data["status"].(map[string]any)
	require.Equal(t, "active", fmt.Sprint(status["status"]), "account server status: %v", status)

	return p, url
}

func TestFullResolver_AccountLifecycle(t *testing.T) {
	p, url := setupFullResolver(t)

	p.write("accounts/op/app", nil)
	assert.Equal(t, true, p.accountSyncStatus(op, "app")["synced"])

	p.write("users/op/app/alice", map[string]any{"claims": userClaims})
	creds := p.read("creds/op/app/alice", map[string]any{"ttl": "1h"})

	nc, err := connectUser(url, creds)
	require.NoError(t, err, "user of a pushed account should connect")
	requireRoundTrip(t, nc, "app.hello")
	nc.Close()

	// deleting the account removes it from the server
	p.delete("accounts/op/app")
	requireConnectFails(t, url, creds)
}

func TestFullResolver_LeaseRevocation(t *testing.T) {
	p, url := setupFullResolver(t)

	p.write("accounts/op/app", nil)
	p.write("users/op/app/alice", map[string]any{"claims": userClaims})
	creds := p.read("creds/op/app/alice", map[string]any{"ttl": "1h"})

	closed := make(chan struct{})
	nc, err := connectUser(url, creds, nats.ClosedHandler(func(*nats.Conn) { close(closed) }))
	require.NoError(t, err)
	defer nc.Close()
	requireRoundTrip(t, nc, "app.hello")

	p.revoke(creds)

	// the server drops connections of revoked users and rejects new ones
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("revoked connection was not closed")
	}
	requireConnectFails(t, url, creds)
}

func TestFullResolver_EphemeralLeaseRevocation(t *testing.T) {
	p, url := setupFullResolver(t)

	p.write("accounts/op/app", nil)
	p.write("ephemeral-users/op/app/worker", map[string]any{"claims": userClaims})
	creds := p.read("ephemeral-creds/op/app/worker/session1", map[string]any{"ttl": "1h"})

	nc, err := connectUser(url, creds)
	require.NoError(t, err)
	nc.Close()

	p.revoke(creds)
	requireConnectFails(t, url, creds)
}

func TestFullResolver_RotateUserRevokes(t *testing.T) {
	p, url := setupFullResolver(t)

	p.write("accounts/op/app", nil)
	p.write("users/op/app/alice", map[string]any{"claims": userClaims})
	oldCreds := p.read("creds/op/app/alice", map[string]any{"ttl": "1h"})

	p.write("rotate-user/op/app/alice", map[string]any{"revoke": true})
	requireConnectFails(t, url, oldCreds)

	newCreds := p.read("creds/op/app/alice", map[string]any{"ttl": "1h"})
	nc, err := connectUser(url, newCreds)
	require.NoError(t, err, "creds for the rotated key should connect")
	nc.Close()
}

func TestFullResolver_SigningKeyDeletion(t *testing.T) {
	p, url := setupFullResolver(t)

	p.write("accounts/op/app", nil)
	p.write("account-signing-keys/op/app/sk1", nil)
	p.write("users/op/app/alice", map[string]any{
		"claims":              userClaims,
		"default_signing_key": "sk1",
	})
	creds := p.read("creds/op/app/alice", map[string]any{"ttl": "1h"})

	nc, err := connectUser(url, creds)
	require.NoError(t, err)
	nc.Close()

	// the server must stop trusting the deleted key
	p.delete("account-signing-keys/op/app/sk1")
	requireConnectFails(t, url, creds)
}

func TestFullResolver_ScopedSigningKey(t *testing.T) {
	p, url := setupFullResolver(t)

	p.write("accounts/op/app", nil)
	p.write("account-signing-keys/op/app/scoped", map[string]any{
		"scoped": true,
		"permission_template": map[string]any{
			"pub": map[string]any{"allow": []string{"app.scoped.>"}},
			"sub": map[string]any{"allow": []string{"app.scoped.>", "_INBOX.>"}},
		},
	})
	p.write("account-signing-keys/op/app/unscoped", nil)
	p.write("users/op/app/alice", map[string]any{
		"default_signing_key": "scoped",
	})

	creds := p.read("creds/op/app/alice", nil)
	nc, err := connectUser(url, creds)
	require.NoError(t, err)
	requireRoundTrip(t, nc, "app.scoped.hello")
	nc.Close()

	// a caller can't escape the scope by picking another signing key
	resp, err := p.request(logical.ReadOperation, "creds/op/app/alice", map[string]any{
		"signing_key": "unscoped",
	})
	require.NoError(t, err)
	assert.ErrorContains(t, resp.Error(), "not allowed")
}

func TestFullResolver_CredsAlwaysExpire(t *testing.T) {
	p, url := setupFullResolver(t)

	p.write("accounts/op/app", nil)
	p.write("users/op/app/alice", map[string]any{
		"claims":        userClaims,
		"creds_max_ttl": "1m",
	})

	creds := p.read("creds/op/app/alice", map[string]any{"ttl": 0})
	claims, err := jwt.DecodeUserClaims(creds.Data["jwt"].(string))
	require.NoError(t, err)
	assert.NotZero(t, claims.Expires)
	assert.LessOrEqual(t, claims.Expires, time.Now().Add(time.Minute).Unix())

	nc, err := connectUser(url, creds)
	require.NoError(t, err)
	nc.Close()
}

func TestFullResolver_ServersChange(t *testing.T) {
	p := newPlugin(t)
	p.write("operators/"+op, nil)

	s := startNats(t, p, op, fullResolver(t))

	// start out pointed at a server that doesn't exist
	p.write("account-servers/"+op, map[string]any{
		"servers":         []string{"nats://127.0.0.1:1"},
		"connect_timeout": 1,
	})
	status := p.read("account-servers/"+op, nil).Data["status"].(map[string]any)
	require.Equal(t, "error", fmt.Sprint(status["status"]))

	// fixing the url reconnects
	p.write("account-servers/"+op, map[string]any{
		"servers": []string{s.ClientURL()},
	})
	status = p.read("account-servers/"+op, nil).Data["status"].(map[string]any)
	require.Equal(t, "active", fmt.Sprint(status["status"]), "account server status: %v", status)

	p.write("accounts/op/app", nil)
	assert.Equal(t, true, p.accountSyncStatus(op, "app")["synced"])
}

func TestCacheResolver_AccountLookup(t *testing.T) {
	p := newPlugin(t)
	p.write("operators/"+op, nil)

	// the cache resolver doesn't answer lookups itself; it fetches unknown
	// accounts through them, so only the plugin can provide the jwt
	s := startNats(t, p, op, fmt.Sprintf("resolver: { type: cache, dir: %q, ttl: \"1m\" }\n", t.TempDir()))
	url := s.ClientURL()

	p.write("account-servers/"+op, map[string]any{
		"servers":         []string{url},
		"disable_deletes": true,
	})

	p.write("accounts/op/app", nil)
	p.write("users/op/app/alice", map[string]any{"claims": userClaims})
	creds := p.read("creds/op/app/alice", nil)

	for range 2 {
		// the second connection exercises the plugin's cached account lookup
		nc, err := connectUser(url, creds)
		require.NoError(t, err, "account should be resolved through a lookup")
		requireRoundTrip(t, nc, "app.hello")
		nc.Close()
	}

	// after a rotation, the new account key resolves through a lookup too
	p.write("rotate-account/op/app", nil)
	creds = p.read("creds/op/app/alice", nil)

	nc, err := connectUser(url, creds)
	require.NoError(t, err, "rotated account should be resolved through a lookup")
	requireRoundTrip(t, nc, "app.hello")
	nc.Close()
}

func TestMemoryResolver_ReportsUnsynced(t *testing.T) {
	p := newPlugin(t)
	p.write("operators/"+op, nil)

	// the memory resolver only knows preloaded accounts and doesn't accept pushes
	s := startNats(t, p, op, "resolver: MEMORY\n")

	p.write("account-servers/"+op, map[string]any{
		"servers":         []string{s.ClientURL()},
		"sync_now":        false,
		"disable_lookups": true,
	})

	resp := p.write("accounts/op/app", nil)
	assert.NotEmpty(t, resp.Warnings, "a push nobody accepted should warn")

	sync := p.accountSyncStatus(op, "app")
	assert.Equal(t, false, sync["synced"])
	assert.Contains(t, sync["last_error"], "no responders")
}
