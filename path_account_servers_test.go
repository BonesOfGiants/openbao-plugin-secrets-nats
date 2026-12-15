package natsbackend

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bonesofgiants/openbao-plugin-secrets-nats/pkg/abstractnats"
	"github.com/bonesofgiants/openbao-plugin-secrets-nats/pkg/accountserver"
	nats "github.com/nats-io/nats.go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackend_Operator_AccountServer_Config(t *testing.T) {
	type testConfig struct {
		data         map[string]any
		expected     map[string]any
		expectLookup bool
		err          error
	}
	runTest := func(_t *testing.T, tc testConfig) {
		n := abstractnats.NewMock(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		resp := SetupTestOperator(t, id.operatorId(), nil)

		if tc.expectLookup {
			n.ExpectSubscription(accountserver.SysAccountClaimsLookupSubject)
		}

		// disable syncing for config tests
		tc.data["sync_now"] = false

		// create config
		resp, err := WriteConfig(t, id, tc.data)
		if err != nil || (resp != nil && resp.IsError()) {
			if tc.err == nil {
				t.Fatalf("err: %s; resp: %#v\n", err, resp)
			} else if err != nil && err.Error() == tc.err.Error() {
				return
			} else if err == nil && resp.Error().Error() == tc.err.Error() {
				return
			} else {
				t.Fatalf("expected err message: %q, got %q, response error: %q", tc.err, err, resp.Error())
			}
		}

		if tc.err != nil {
			if resp == nil || !resp.IsError() {
				t.Fatalf("expected err, got none")
			}
		}

		// read config
		resp, err = ReadConfig(t, id)
		RequireNoRespError(t, resp, err)

		assert.EqualValues(t, tc.expected, resp.Data)

		// delete config
		DeleteConfig(t, id, nil)
	}

	t.Run("must provide a server", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			runTest(t, testConfig{
				data: map[string]any{},
				err:  errors.New(`must provide at least one server`),
			})
		})
	})

	t.Run("minimal config", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			runTest(t, testConfig{
				data: map[string]any{
					"servers": []string{"nats://localhost:4222"},
				},
				expectLookup: true,
				expected: map[string]any{
					"servers":     []string{"nats://localhost:4222"},
					"client_name": DefaultAccountServerClientName,

					"status": map[string]any{
						"status":             AccountServerStatusActive,
						"last_status_change": time.Now().Unix(),
					},
				},
			})
		})
	})

	t.Run("override defaults", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			runTest(t, testConfig{
				data: map[string]any{
					"servers":         []string{"nats://localhost:4222"},
					"connect_timeout": "10s",
					"max_reconnects":  5,
					"reconnect_wait":  "10s",
					"client_name":     "test-name",
					"disable_lookups": true,
					"sync_now":        false,
					"suspend":         true,
				},
				expectLookup: false,
				expected: map[string]any{
					"connect_timeout": 10,
					"disable_lookups": true,
					"max_reconnects":  5,
					"reconnect_wait":  10,
					"servers":         []string{"nats://localhost:4222"},
					"suspend":         true,
					"client_name":     "test-name",

					"status": map[string]any{
						"status":             AccountServerStatusSuspended,
						"last_status_change": time.Now().Unix(),
					},
				},
			})
		})
	})

	t.Run("missing operator", func(_t *testing.T) {
		t := testBackend(_t)

		id := AccountServerId("op1")
		resp, err := WriteConfig(t, id, nil)
		assert.NoError(t, err)
		assert.ErrorContains(t, resp.Error(), "operator \"op1\" does not exist")
	})

	t.Run("missing system account", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		defer n.AssertNoLingering(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		SetupTestOperator(t, id.operatorId(), map[string]any{
			"create_system_account": false,
		})

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"sync_now":        false,
			"disable_lookups": true,
		})
		assert.NoError(t, err)
		assert.ErrorContains(t, resp.Error(), "a system account is required for sync: operator \"op1\" system account \"SYS\" does not exist")
	})

	t.Run("non-existent operator", func(_t *testing.T) {
		t := testBackend(_t)

		id := AccountServerId("op1")
		resp, err := WriteConfig(t, id, nil)
		assert.NoError(t, err)
		assert.ErrorContains(t, resp.Error(), "operator \"op1\" does not exist")
	})

	t.Run("existence check", func(_t *testing.T) {
		t := testBackend(_t)

		id := AccountServerId("op1")
		SetupTestOperator(t, id.operatorId(), nil)
		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"sync_now":        false,
			"disable_lookups": true,
		})
		RequireNoRespError(t, resp, err)

		hasCheck, found, err := ExistenceCheckConfig(t, id)
		assert.NoError(t, err)
		assert.True(t, hasCheck, "existence check not found")
		assert.True(t, found, "item not found")
	})
}

func TestBackend_Operator_AccountServer_Update(t *testing.T) {
	t.Run("sync_now by default", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		defer n.AssertNoLingering(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		SetupTestOperator(t, id.operatorId(), nil)

		// sys account
		var receivedJwt string
		ExpectUpdateSync(t, n, &receivedJwt)

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"disable_lookups": true,
		})
		RequireNoRespError(t, resp, err)

		resp, err = ReadJwtRaw(t, id.operatorId().accountId("SYS"))
		RequireNoRespError(t, resp, err)

		assert.Equal(t, resp.Data["jwt"].(string), receivedJwt)
	})

	t.Run("explicit sync_now", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		defer n.AssertNoLingering(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		SetupTestOperator(t, id.operatorId(), nil)

		// sys account
		var receivedJwt string
		ExpectUpdateSync(t, n, &receivedJwt)

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"sync_now":        true,
			"disable_lookups": true,
		})
		RequireNoRespError(t, resp, err)

		resp, err = ReadJwtRaw(t, id.operatorId().accountId("SYS"))
		RequireNoRespError(t, resp, err)

		assert.Equal(t, resp.Data["jwt"].(string), receivedJwt)
	})

	t.Run("disable sync_now", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		defer n.AssertNoLingering(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		SetupTestOperator(t, id.operatorId(), nil)

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"sync_now":        false,
			"disable_lookups": true,
		})
		RequireNoRespError(t, resp, err)
	})

	t.Run("sync account creation", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		defer n.AssertNoLingering(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		SetupTestOperator(t, id.operatorId(), nil)

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"sync_now":        false,
			"disable_lookups": true,
		})
		RequireNoRespError(t, resp, err)

		var receivedJwt string
		ExpectUpdateSync(t, n, &receivedJwt)

		accId := id.operatorId().accountId("acc1")
		SetupTestAccount(t, accId, nil)

		resp, err = ReadJwtRaw(t, accId)
		RequireNoRespError(t, resp, err)

		assert.Equal(t, resp.Data["jwt"].(string), receivedJwt)
	})

	t.Run("sync account deletion", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		defer n.AssertNoLingering(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		opId := id.operatorId()
		SetupTestOperator(t, opId, nil)

		opPublicKey := ReadPublicKey(t, opId)

		// create config disabled
		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"suspend":         true,
			"sync_now":        false,
			"disable_lookups": true,
		})
		RequireNoRespError(t, resp, err)

		accId := opId.accountId("acc1")
		SetupTestAccount(t, accId, nil)

		// re-enable config
		resp, err = WriteConfig(t, id, map[string]any{
			"suspend":  false,
			"sync_now": false,
		})
		RequireNoRespError(t, resp, err)

		accPublicKey := ReadPublicKey(t, accId)

		ExpectDeleteSync(t, n, opPublicKey, accPublicKey)

		DeleteConfig(t, accId, nil)
	})

	t.Run("no sync account creation if suspended", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		defer n.AssertNoLingering(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		opId := id.operatorId()
		SetupTestOperator(t, opId, nil)

		// create config disabled
		resp, err := WriteConfig(t, id, map[string]any{
			"servers": []string{"nats://localhost:4222"},
			"suspend": true,
		})
		RequireNoRespError(t, resp, err)

		accId := opId.accountId("acc1")
		SetupTestAccount(t, accId, nil)
	})

	t.Run("no sync account delete if suspended", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		defer n.AssertNoLingering(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		opId := id.operatorId()
		SetupTestOperator(t, opId, nil)

		// create config disabled
		resp, err := WriteConfig(t, id, map[string]any{
			"servers": []string{"nats://localhost:4222"},
			"suspend": true,
		})
		RequireNoRespError(t, resp, err)

		accId := opId.accountId("acc1")
		SetupTestAccount(t, accId, nil)

		DeleteConfig(t, accId, nil)
	})

	t.Run("disable lookups", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		opId := id.operatorId()
		SetupTestOperator(t, opId, nil)

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"disable_lookups": true,
			"sync_now":        false,
		})
		RequireNoRespError(t, resp, err)

		n.AssertNoLingering(_t)
	})

	t.Run("disable updates", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		opId := id.operatorId()
		SetupTestOperator(t, opId, nil)

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"disable_lookups": true,
			"disable_updates": true,
			"sync_now":        false,
		})
		RequireNoRespError(t, resp, err)

		resp, err = WriteConfig(t, opId.accountId("acc1"), nil)
		RequireNoRespError(t, resp, err)

		n.AssertNoLingering(_t)
	})

	t.Run("disable deletes", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		opId := id.operatorId()
		SetupTestOperator(t, opId, nil)

		resp, err := WriteConfig(t, opId.accountId("acc1"), nil)
		RequireNoRespError(t, resp, err)

		resp, err = WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"disable_lookups": true,
			"disable_deletes": true,
			"sync_now":        false,
		})
		RequireNoRespError(t, resp, err)

		resp, err = DeleteConfig(t, opId.accountId("acc1"), nil)
		RequireNoRespError(t, resp, err)

		n.AssertNoLingering(_t)
	})
}

func TestBackend_Operator_AccountServer_Lookup(_t *testing.T) {
	n := abstractnats.NewMock(_t)
	defer n.AssertNoLingering(_t)
	t := testBackendWithNats(_t, n)

	id := AccountServerId("op1")
	opId := id.operatorId()
	SetupTestOperator(t, opId, map[string]any{
		"create_system_account": true,
	})

	accId := opId.accountId("acc1")
	SetupTestAccount(t, accId, nil)

	publicKey := ReadPublicKey(t, accId)
	resp, err := ReadJwtRaw(t, accId)
	RequireNoRespError(t, resp, err)
	jwt := resp.Data["jwt"].(string)

	subject := strings.Replace(accountserver.SysAccountClaimsLookupSubject, "*", publicKey, 1)
	reply := nats.NewInbox()
	sub := n.ExpectSubscription(accountserver.SysAccountClaimsLookupSubject)

	// queue up the call
	sub.Publish(subject, reply, nil)

	n.ExpectPublish(reply, func(m abstractnats.MockNatsConnection, subj, reply string, data []byte) error {
		assert.Equal(t, jwt, string(data))
		return nil
	})

	resp, err = WriteConfig(t, id, map[string]any{
		"servers":  []string{"nats://localhost:4222"},
		"sync_now": false,
	})
	RequireNoRespError(t, resp, err)
}

func TestBackend_Operator_AccountServer_Status(t *testing.T) {
	t.Run("active", func(t *testing.T) {
		synctest.Test(t, func(_t *testing.T) {
			nats := abstractnats.NewMock(_t)
			t := testBackendWithNats(_t, nats)

			id := AccountServerId("op1")
			opId := id.operatorId()
			SetupTestOperator(t, opId, map[string]any{
				"create_system_account": true,
			})

			resp, err := WriteConfig(t, id, map[string]any{
				"servers":         []string{"nats://localhost:4222"},
				"sync_now":        false,
				"disable_lookups": true,
			})
			RequireNoRespError(t, resp, err)

			resp, err = ReadConfig(t, id)
			RequireNoRespError(t, resp, err)

			require.Contains(t, resp.Data, "status")

			assert.Equal(t,
				map[string]any{
					"status":             AccountServerStatusActive,
					"last_status_change": time.Now().Unix(),
				},
				resp.Data["status"],
			)
		})
	})

	t.Run("suspended", func(t *testing.T) {
		synctest.Test(t, func(_t *testing.T) {
			t := testBackend(_t)

			id := AccountServerId("op1")
			SetupTestOperator(t, id.operatorId(), map[string]any{
				"create_system_account": true,
			})

			resp, err := WriteConfig(t, id, map[string]any{
				"servers": []string{"nats://localhost:4222"},
				"suspend": true,
			})
			RequireNoRespError(t, resp, err)

			resp, err = ReadConfig(t, id)
			RequireNoRespError(t, resp, err)

			require.Contains(t, resp.Data, "status")

			assert.Equal(t,
				map[string]any{
					"status":             AccountServerStatusSuspended,
					"last_status_change": time.Now().Unix(),
				},
				resp.Data["status"],
			)
		})
	})

	t.Run("update to suspended", func(t *testing.T) {
		synctest.Test(t, func(_t *testing.T) {
			nats := abstractnats.NewMock(_t)
			t := testBackendWithNats(_t, nats)

			id := AccountServerId("op1")
			SetupTestOperator(t, id.operatorId(), map[string]any{
				"create_system_account": true,
			})

			resp, err := WriteConfig(t, id, map[string]any{
				"servers":         []string{"nats://localhost:4222"},
				"sync_now":        false,
				"disable_lookups": true,
			})
			RequireNoRespError(t, resp, err)

			resp, err = WriteConfig(t, id, map[string]any{
				"suspend": true,
			})
			RequireNoRespError(t, resp, err)

			resp, err = ReadConfig(t, id)
			RequireNoRespError(t, resp, err)

			require.Contains(t, resp.Data, "status")

			assert.Equal(t,
				map[string]any{
					"status":             AccountServerStatusSuspended,
					"last_status_change": time.Now().Unix(),
				},
				resp.Data["status"],
			)
		})
	})

	t.Run("disabling all behaviors suspends account server", func(_t *testing.T) {
		synctest.Test(t, func(_t *testing.T) {
			nats := abstractnats.NewMock(_t)
			t := testBackendWithNats(_t, nats)

			id := AccountServerId("op1")
			SetupTestOperator(t, id.operatorId(), map[string]any{
				"create_system_account": true,
			})

			resp, err := WriteConfig(t, id, map[string]any{
				"servers":         []string{"nats://localhost:4222"},
				"sync_now":        false,
				"disable_lookups": true,
				"disable_updates": true,
				"disable_deletes": true,
			})
			RequireNoRespError(t, resp, err)

			resp, err = ReadConfig(t, id)
			RequireNoRespError(t, resp, err)

			require.Contains(t, resp.Data, "status")

			assert.Equal(t,
				map[string]any{
					"status":             AccountServerStatusSuspended,
					"last_status_change": time.Now().Unix(),
				},
				resp.Data["status"],
			)
		})
	})

	t.Run("conn error", func(t *testing.T) {
		synctest.Test(t, func(_t *testing.T) {
			expectedErr := fmt.Errorf("a connection error happened")

			nats := abstractnats.NewMockError(_t, expectedErr)
			t := testBackendWithNats(_t, nats)

			id := AccountServerId("op1")
			SetupTestOperator(t, id.operatorId(), map[string]any{
				"create_system_account": true,
			})

			resp, err := WriteConfig(t, id, map[string]any{
				"servers":         []string{"nats://localhost:4222"},
				"sync_now":        false,
				"disable_lookups": true,
			})
			RequireNoRespError(t, resp, err)

			resp, err = ReadConfig(t, id)
			RequireNoRespError(t, resp, err)

			require.Contains(t, resp.Data, "status")

			assert.Equal(t,
				map[string]any{
					"status":             AccountServerStatusError,
					"last_status_change": time.Now().Unix(),
					"error":              fmt.Sprintf("failed to create nats connection: %v", expectedErr.Error()),
				},
				resp.Data["status"],
			)
		})
	})
}

func TestBackend_Operator_AccountServer_Reconnect(t *testing.T) {
	t.Run("changing servers reconnects", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		t := testBackendWithNats(_t, n)
		b := t.Backend.(*backend)

		var connectedTo [][]string
		b.NatsConnectionFunc = func(servers []string, o ...nats.Option) (abstractnats.NatsConnection, error) {
			connectedTo = append(connectedTo, servers)
			return n.ValidateConnection(servers, o...)
		}

		id := AccountServerId("op1")
		SetupTestOperator(t, id.operatorId(), nil)

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://broken:4222"},
			"sync_now":        false,
			"disable_lookups": true,
		})
		RequireNoRespError(t, resp, err)

		resp, err = WriteConfig(t, id, map[string]any{
			"servers":  []string{"nats://working:4222"},
			"sync_now": false,
		})
		RequireNoRespError(t, resp, err)

		assert.Equal(t, [][]string{{"nats://broken:4222"}, {"nats://working:4222"}}, connectedTo)
	})
}

func TestBackend_Operator_AccountServer_Close(t *testing.T) {
	setup := func(_t *testing.T) (testContext, abstractnats.MockNatsConnection, accountServerId) {
		n := abstractnats.NewMock(_t)
		t := testBackendWithNats(_t, n)

		id := AccountServerId("op1")
		SetupTestOperator(t, id.operatorId(), nil)

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"sync_now":        false,
			"disable_lookups": true,
		})
		RequireNoRespError(t, resp, err)

		b := t.Backend.(*backend)
		require.NotNil(t, b.accServerCache[id.op], "connection should be cached")

		return t, n, id
	}

	assertClosed := func(t testContext, n abstractnats.MockNatsConnection, id accountServerId) {
		n.AssertClosed()
		b := t.Backend.(*backend)
		assert.Nil(t, b.accServerCache[id.op], "connection should no longer be cached")
	}

	t.Run("suspending closes the connection", func(_t *testing.T) {
		t, n, id := setup(_t)

		resp, err := WriteConfig(t, id, map[string]any{
			"suspend":  true,
			"sync_now": false,
		})
		RequireNoRespError(t, resp, err)

		assertClosed(t, n, id)
	})

	t.Run("deleting the account server closes the connection", func(_t *testing.T) {
		t, n, id := setup(_t)

		resp, err := DeleteConfig(t, id, nil)
		RequireNoRespError(t, resp, err)

		assertClosed(t, n, id)
	})

	t.Run("deleting the operator closes the connection", func(_t *testing.T) {
		t, n, id := setup(_t)

		resp, err := DeleteConfig(t, id.operatorId(), nil)
		RequireNoRespError(t, resp, err)

		assertClosed(t, n, id)
	})
}

func TestBackend_Operator_AccountServer_ConnectionEvents(t *testing.T) {
	n := abstractnats.NewMock(t)
	tc := testBackendWithNats(t, n)
	b := tc.Backend.(*backend)

	connects := 0
	var opts nats.Options
	b.NatsConnectionFunc = func(servers []string, o ...nats.Option) (abstractnats.NatsConnection, error) {
		connects++
		opts = nats.GetDefaultOptions()
		for _, opt := range o {
			require.NoError(t, opt(&opts))
		}
		return n.ValidateConnection(servers, o...)
	}

	id := AccountServerId("op1")
	SetupTestOperator(tc, id.operatorId(), nil)

	resp, err := WriteConfig(tc, id, map[string]any{
		"servers":         []string{"nats://localhost:4222"},
		"sync_now":        false,
		"disable_lookups": true,
	})
	RequireNoRespError(tc, resp, err)
	require.Equal(t, 1, connects)
	srv := b.accServerCache[id.op]
	require.NotNil(t, srv)

	// a disconnect is left to nats.go's own reconnect logic
	opts.DisconnectedErrCB(nil, errors.New("connection reset"))
	assert.Equal(t, 1, connects)
	assert.Same(t, srv, b.accServerCache[id.op])

	// a closed connection is forgotten without reconnecting from the handler
	opts.ClosedCB(nil)
	assert.Equal(t, 1, connects)
	assert.Nil(t, b.accServerCache[id.op])

	// the next use reconnects
	_, err = b.startAccountServer(context.Background(), id, false)
	require.NoError(t, err)
	assert.Equal(t, 2, connects)
	assert.NotNil(t, b.accServerCache[id.op])
}

func TestBackend_Operator_AccountServer_ConnectionOptions(t *testing.T) {
	connectWith := func(t *testing.T, config map[string]any) nats.Options {
		n := abstractnats.NewMock(t)
		tc := testBackendWithNats(t, n)
		b := tc.Backend.(*backend)

		var opts nats.Options
		b.NatsConnectionFunc = func(servers []string, o ...nats.Option) (abstractnats.NatsConnection, error) {
			opts = nats.GetDefaultOptions()
			for _, opt := range o {
				require.NoError(t, opt(&opts))
			}
			return n.ValidateConnection(servers, o...)
		}

		id := AccountServerId("op1")
		SetupTestOperator(tc, id.operatorId(), nil)

		config["servers"] = []string{"nats://localhost:4222"}
		config["sync_now"] = false
		config["disable_lookups"] = true
		resp, err := WriteConfig(tc, id, config)
		RequireNoRespError(tc, resp, err)

		return opts
	}

	t.Run("unset values keep the nats defaults", func(t *testing.T) {
		opts := connectWith(t, map[string]any{})

		defaults := nats.GetDefaultOptions()
		assert.Equal(t, defaults.Timeout, opts.Timeout)
		assert.Equal(t, defaults.ReconnectWait, opts.ReconnectWait)
		assert.Equal(t, defaults.MaxReconnect, opts.MaxReconnect)
	})

	t.Run("set values are used", func(t *testing.T) {
		opts := connectWith(t, map[string]any{
			"connect_timeout": "5s",
			"reconnect_wait":  "3s",
			"max_reconnects":  -1,
		})

		assert.Equal(t, 5*time.Second, opts.Timeout)
		assert.Equal(t, 3*time.Second, opts.ReconnectWait)
		assert.Equal(t, -1, opts.MaxReconnect)
	})
}

func testCaCertPem(t *testing.T) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestBackend_Operator_AccountServer_TlsCaCert(t *testing.T) {
	t.Run("invalid ca cert is rejected", func(_t *testing.T) {
		t := testBackend(_t)

		id := AccountServerId("op1")
		SetupTestOperator(t, id.operatorId(), nil)

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":     []string{"nats://localhost:4222"},
			"tls_ca_cert": "not a certificate",
		})
		require.NoError(t, err)
		assert.ErrorContains(t, resp.Error(), "invalid tls_ca_cert")
	})

	t.Run("ca cert configures tls", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		t := testBackendWithNats(_t, n)
		b := t.Backend.(*backend)

		var opts nats.Options
		b.NatsConnectionFunc = func(servers []string, o ...nats.Option) (abstractnats.NatsConnection, error) {
			opts = nats.GetDefaultOptions()
			for _, opt := range o {
				require.NoError(t, opt(&opts))
			}
			return n.ValidateConnection(servers, o...)
		}

		id := AccountServerId("op1")
		SetupTestOperator(t, id.operatorId(), nil)

		caCert := testCaCertPem(_t)
		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"sync_now":        false,
			"disable_lookups": true,
			"tls_ca_cert":     caCert,
		})
		RequireNoRespError(t, resp, err)

		assert.True(t, opts.Secure)
		require.NotNil(t, opts.TLSConfig)
		assert.NotNil(t, opts.TLSConfig.RootCAs)

		resp, err = ReadConfig(t, id)
		RequireNoRespError(t, resp, err)
		assert.Equal(t, caCert, resp.Data["tls_ca_cert"])
	})
}
