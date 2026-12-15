package natsbackend

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bonesofgiants/openbao-plugin-secrets-nats/pkg/abstractnats"
	"github.com/bonesofgiants/openbao-plugin-secrets-nats/pkg/accountserver"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	complexAccountClaimsSample = fromAccountClaims(
		&jwt.Account{
			GenericFields: jwt.GenericFields{
				Tags: jwt.TagList{
					"tag1",
					"tag2",
				},
			},
		},
	)
)

func TestBackend_Account_Config(t *testing.T) {
	testCases := []struct {
		name     string
		data     map[string]any
		expected map[string]any
		err      error
	}{
		{
			name: "invalid jwt",
			data: map[string]any{
				"claims": fromAccountClaims(
					&jwt.Account{
						Imports: []*jwt.Import{
							nil,
						},
					},
				),
			},
			err: errors.New(`failed to encode account jwt: null import is not allowed`),
		},
		{
			name: "default behavior",
			data: map[string]any{},
			expected: map[string]any{
				"status": map[string]any{
					"is_managed":        false,
					"is_system_account": false,
				},
			},
		},
		{
			name: "default signing key",
			data: map[string]any{
				"default_signing_key": "sk1",
			},
			expected: map[string]any{
				"default_signing_key": "sk1",
				"status": map[string]any{
					"is_managed":        false,
					"is_system_account": false,
				},
			},
		},
		{
			name: "set basic claims",
			data: map[string]any{
				"claims": map[string]any{},
			},
			expected: map[string]any{
				"claims": map[string]any{},
				"status": map[string]any{
					"is_managed":        false,
					"is_system_account": false,
				},
			},
		},
		{
			name: "set old-style claims",
			data: map[string]any{
				"claims": map[string]any{
					"tags": []string{"tag1", "tag2"},
				},
			},
			expected: map[string]any{
				"claims": map[string]any{
					"tags": []any{"tag1", "tag2"},
				},
				"status": map[string]any{
					"is_managed":        false,
					"is_system_account": false,
				},
			},
		},
		{
			name: "set complex claims",
			data: map[string]any{
				"claims": complexAccountClaimsSample,
			},
			expected: map[string]any{
				"claims": complexAccountClaimsSample,
				"status": map[string]any{
					"is_managed":        false,
					"is_system_account": false,
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(_t *testing.T) {
			t := testBackend(_t)
			id := AccountId("op1", "acc1")

			SetupTestOperator(t, id.operatorId(), nil)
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
			checkFound, exists, err := ExistenceCheckConfig(t, id)
			assert.True(t, checkFound)
			assert.True(t, exists)

			resp, err = ReadConfig(t, id)
			RequireNoRespError(t, resp, err)

			assert.EqualValues(t, tc.expected, resp.Data)

			// ensure nkey exists
			resp, err = ReadNkeyRaw(t, id)
			RequireNoRespError(t, resp, err)
			assert.NotNil(t, resp)

			// ensure jwt exists
			resp, err = ReadJwtRaw(t, id)
			RequireNoRespError(t, resp, err)
			assert.NotNil(t, resp)

			// delete config
			resp, err = DeleteConfig(t, id, nil)
			RequireNoRespError(t, resp, err)

			// ensure nkey is deleted
			resp, err = ReadNkeyRaw(t, id)
			RequireNoRespError(t, resp, err)
			assert.Nil(t, resp)

			// ensure jwt is deleted
			resp, err = ReadJwtRaw(t, id)
			RequireNoRespError(t, resp, err)
			assert.Nil(t, resp)
		})
	}

	t.Run("clear existing claims", func(_t *testing.T) {
		t := testBackend(_t)

		accId := AccountId("op1", "acc1")
		SetupTestAccount(t, accId, map[string]any{
			"claims": map[string]any{
				"tags": []any{"test-tag"},
			},
		})

		WriteConfig(t, accId, map[string]any{
			"claims": nil,
		})

		resp, err := ReadConfig(t, accId)
		RequireNoRespError(t, resp, err)

		assert.NotContains(t, resp.Data, "claims")
	})

	t.Run("non-existent operator", func(_t *testing.T) {
		t := testBackend(_t)

		id := AccountId("op1", "acc1")
		resp, err := WriteConfig(t, id, nil)
		assert.NoError(t, err)
		assert.ErrorContains(t, resp.Error(), "operator \"op1\" does not exist")
	})

	t.Run("list", func(_t *testing.T) {
		t := testBackend(_t)

		opId := OperatorId("op1")
		SetupTestOperator(t, opId, map[string]any{
			"create_system_account": false,
		})

		accId1 := opId.accountId("acc1")
		SetupTestAccount(t, accId1, nil)

		accId2 := opId.accountId("acc2")
		SetupTestAccount(t, accId2, nil)

		accId3 := opId.accountId("acc3")
		SetupTestAccount(t, accId3, nil)

		req := &logical.Request{
			Operation: logical.ListOperation,
			Path:      opId.accountsConfigPrefix(),
			Storage:   t,
			Data:      map[string]any{},
		}
		resp, err := t.HandleRequest(context.Background(), req)
		RequireNoRespError(t, resp, err)

		assert.ElementsMatch(t, []string{"acc1", "acc2", "acc3"}, resp.Data["keys"])

		// jwts
		req.Path = opId.accountsJwtPrefix()
		resp, err = t.HandleRequest(context.Background(), req)
		RequireNoRespError(t, resp, err)

		assert.ElementsMatch(t, []string{"acc1", "acc2", "acc3"}, resp.Data["keys"])

		// keys
		req.Path = opId.accountsNkeyPrefix()
		resp, err = t.HandleRequest(context.Background(), req)
		RequireNoRespError(t, resp, err)

		assert.ElementsMatch(t, []string{"acc1", "acc2", "acc3"}, resp.Data["keys"])
	})

	t.Run("existence check", func(_t *testing.T) {
		t := testBackend(_t)

		id := AccountId("op1", "acc1")
		SetupTestAccount(t, id, nil)

		hasCheck, found, err := ExistenceCheckConfig(t, id)
		assert.NoError(t, err)
		assert.True(t, hasCheck, "existence check not found")
		assert.True(t, found, "item not found")
	})
}

func TestBackend_Account_List(t *testing.T) {
	paths := []string{
		accountsPathPrefix,
		accountImportsPathPrefix,
		accountSigningKeysPathPrefix,
		revocationsPathPrefix,
		usersPathPrefix,
		userKeysPathPrefix,
		credsPathPrefix,
		ephemeralUsersPathPrefix,
		ephemeralCredsPathPrefix,
	}

	for _, path := range paths {
		t.Run(path, func(_t *testing.T) {
			t := testBackend(_t)

			opId := OperatorId("op1")
			SetupTestOperator(t, opId, map[string]any{
				"create_system_account": false,
			})

			acc1 := opId.accountId("acc1")
			SetupTestAccount(t, acc1, nil)

			acc2 := opId.accountId("acc2")
			SetupTestAccount(t, acc2, nil)

			acc3 := opId.accountId("acc3")
			SetupTestAccount(t, acc3, nil)

			req := &logical.Request{
				Operation: logical.ListOperation,
				Path:      path + opId.op,
				Storage:   t,
				Data:      map[string]any{},
			}
			resp, err := t.HandleRequest(context.Background(), req)
			RequireNoRespError(t, resp, err)

			require.Contains(t, resp.Data, "keys")
			assert.ElementsMatch(t, []string{"acc1", "acc2", "acc3"}, resp.Data["keys"])
		})
	}
}

func TestBackend_Account_SigningKeys(t *testing.T) {
	t.Run("operator default signing key", func(_t *testing.T) {
		t := testBackend(_t)

		id := AccountId("op1", "acc1")
		SetupTestOperator(t, id.operatorId(), map[string]any{
			"default_signing_key": "sk1",
		})

		resp, err := WriteConfig(t, id.operatorId().signingKeyId("sk1"), nil)
		RequireNoRespError(t, resp, err)

		resp, err = WriteConfig(t, id, nil)
		RequireNoRespError(t, resp, err)

		skPublicKey := ReadPublicKey(t, id.operatorId().signingKeyId("sk1"))

		accountClaims := ReadJwt[*jwt.AccountClaims](t, id)
		assert.Equal(t, skPublicKey, accountClaims.Issuer)
	})
	t.Run("account signing key overrides operator default", func(_t *testing.T) {
		t := testBackend(_t)

		id := AccountId("op1", "acc1")
		SetupTestOperator(t, id.operatorId(), map[string]any{
			"default_signing_key": "sk1",
		})

		resp, err := WriteConfig(t, id.operatorId().signingKeyId("sk1"), nil)
		RequireNoRespError(t, resp, err)

		resp, err = WriteConfig(t, id.operatorId().signingKeyId("sk2"), nil)
		RequireNoRespError(t, resp, err)

		resp, err = WriteConfig(t, id, map[string]any{
			"signing_key": "sk2",
		})
		RequireNoRespError(t, resp, err)

		skPublicKey := ReadPublicKey(t, id.operatorId().signingKeyId("sk2"))

		accountClaims := ReadJwt[*jwt.AccountClaims](t, id)
		assert.Equal(t, skPublicKey, accountClaims.Issuer)
	})
	t.Run("non-existent signing key defaults to operator identity key", func(_t *testing.T) {
		t := testBackend(_t)

		id := AccountId("op1", "acc1")
		SetupTestOperator(t, id.operatorId(), nil)

		resp, err := WriteConfig(t, id, map[string]any{
			"signing_key": "sk1",
		})
		RequireNoRespError(t, resp, err)

		assert.Contains(t, resp.Warnings, "could not use signing key \"sk1\" (from account definition) as it does not exist; defaulting to operator identity key")

		opPublicKey := ReadPublicKey(t, id.operatorId())

		accountClaims := ReadJwt[*jwt.AccountClaims](t, id)
		assert.Equal(t, opPublicKey, accountClaims.Issuer)
	})
	t.Run("non-existent signing key defaults to operator default key", func(_t *testing.T) {
		t := testBackend(_t)

		id := AccountId("op1", "acc1")
		SetupTestOperator(t, id.operatorId(), map[string]any{
			"default_signing_key": "sk1",
		})

		resp, err := WriteConfig(t, id.operatorId().signingKeyId("sk1"), nil)
		RequireNoRespError(t, resp, err)

		resp, err = WriteConfig(t, id, map[string]any{
			"signing_key": "sk2",
		})
		RequireNoRespError(t, resp, err)

		assert.Contains(t, resp.Warnings, "could not use signing key \"sk2\" (from account definition) as it does not exist; defaulting to \"sk1\" (from operator default)")

		opPublicKey := ReadPublicKey(t, id.operatorId().signingKeyId("sk1"))

		accountClaims := ReadJwt[*jwt.AccountClaims](t, id)
		assert.Equal(t, opPublicKey, accountClaims.Issuer)
	})
}

func TestBackend_Account_Sync(t *testing.T) {
	t.Run("claims modification sync", func(_t *testing.T) {
		nats := abstractnats.NewMock(_t)
		defer nats.AssertNoLingering(_t)
		t := testBackendWithNats(_t, nats)

		id := AccountServerId("op1")
		opId := id.operatorId()
		SetupTestOperator(t, opId, nil)

		accId := opId.accountId("acc1")
		SetupTestAccount(t, accId, nil)

		resp, err := WriteConfig(t, id, map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"sync_now":        false,
			"disable_lookups": true,
		})
		RequireNoRespError(t, resp, err)

		ExpectUpdateSync(t, nats, nil)

		WriteConfig(t, accId, map[string]any{
			"claims": map[string]any{
				"tags": []any{"test-tag"},
			},
		})
	})

	t.Run("status synced", func(t *testing.T) {
		synctest.Test(t, func(_t *testing.T) {
			nats := abstractnats.NewMock(_t)
			defer nats.AssertNoLingering(_t)
			t := testBackendWithNats(_t, nats)

			id := AccountServerId("op1")
			opId := id.operatorId()
			SetupTestOperator(t, opId, nil)

			resp, err := WriteConfig(t, id, map[string]any{
				"servers":         []string{"nats://localhost:4222"},
				"sync_now":        false,
				"disable_lookups": true,
			})
			RequireNoRespError(t, resp, err)

			ExpectUpdateSync(t, nats, nil)

			accId := opId.accountId("acc1")
			SetupTestAccount(t, accId, nil)

			resp, err = ReadConfig(t, accId)
			RequireNoRespError(t, resp, err)

			require.Contains(t, resp.Data, "status")
			require.Contains(t, resp.Data["status"], "sync")

			require.IsType(t, map[string]any{}, resp.Data["status"])

			assert.Equal(t, map[string]any{
				"last_successful_sync": time.Now().Unix(),
				"synced":               true,
			}, resp.Data["status"].(map[string]any)["sync"])
		})
	})

	t.Run("status sync error", func(t *testing.T) {
		synctest.Test(t, func(_t *testing.T) {
			nats := abstractnats.NewMock(_t)
			defer nats.AssertNoLingering(_t)
			t := testBackendWithNats(_t, nats)

			id := AccountServerId("op1")
			opId := id.operatorId()
			SetupTestOperator(t, opId, nil)

			resp, err := WriteConfig(t, id, map[string]any{
				"servers":         []string{"nats://localhost:4222"},
				"sync_now":        false,
				"disable_lookups": true,
			})
			RequireNoRespError(t, resp, err)

			expectedErr := fmt.Errorf("bad publish")
			ExpectUpdateSyncErr(t, nats, expectedErr)

			accId := opId.accountId("acc1")
			SetupTestAccount(t, accId, nil)

			resp, err = ReadConfig(t, accId)
			RequireNoRespError(t, resp, err)

			require.Contains(t, resp.Data, "status")
			require.Contains(t, resp.Data["status"], "sync")

			require.IsType(t, map[string]any{}, resp.Data["status"])

			assert.Equal(t, map[string]any{
				"last_error": "failed to send account update: bad publish",
				"synced":     false,
			}, resp.Data["status"].(map[string]any)["sync"])
		})
	})
}

// build a complex tree of objects and delete the operator
// all objects below it should also be deleted
func TestBackend_Account_CascadingDelete(_t *testing.T) {
	t := testBackend(_t)

	opId := OperatorId("op1")

	accId := opId.accountId("acc1")
	accImpId := accId.importId("imp1")
	accRevId := accId.revocationId("U123")
	accSkId := accId.signingKeyId("sk1")

	userId := accId.userId("user1")
	ephUserId := accId.ephemeralUserId("eph1")

	// operator
	SetupTestOperator(t, opId, nil)

	// account
	SetupTestAccount(t, accId, nil)
	// account import
	impAccKp, err := nkeys.CreateAccount()
	require.NoError(t, err)
	impAccPubKey, err := impAccKp.PublicKey()
	require.NoError(t, err)
	WriteConfig(t, accImpId, map[string]any{
		"imports": []map[string]any{
			{
				"name":    "test-import",
				"subject": "foo",
				"account": impAccPubKey,
			},
		},
	})
	// account revocation
	WriteConfig(t, accRevId, nil)
	// account signing key
	WriteConfig(t, accSkId, nil)

	// user
	SetupTestUser(t, userId, nil)
	// ephemeral user
	SetupTestUser(t, ephUserId, nil)

	// delete account
	DeleteConfig(t, accId, nil)

	// account
	AssertConfigDeleted(t, accId)
	// account import
	AssertConfigDeleted(t, accImpId)
	// account revocation
	AssertConfigDeleted(t, accRevId)
	// account signing key
	AssertConfigDeleted(t, accSkId)
	// account key
	AssertNKeyDeleted(t, accId)
	// account jwt
	AssertJwtDeleted(t, accId)

	// user
	AssertConfigDeleted(t, userId)
	// user key
	AssertNKeyDeleted(t, userId)
	// ephemeral user
	AssertConfigDeleted(t, ephUserId)
}

func TestBackend_Account_DeleteSync(t *testing.T) {
	t.Run("delete is aborted when the nats delete fails", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		defer n.AssertNoLingering(_t)
		t := testBackendWithNats(_t, n)

		accId := AccountId("op1", "acc1")
		SetupTestAccount(t, accId, nil)

		resp, err := WriteConfig(t, accId.operatorId().accountServerId(), map[string]any{
			"servers":         []string{"nats://localhost:4222"},
			"sync_now":        false,
			"disable_lookups": true,
		})
		RequireNoRespError(t, resp, err)

		n.ExpectInboxSubscription()
		n.ExpectPublish(accountserver.SysClaimsDeleteSubject, func(_ abstractnats.MockNatsConnection, _, _ string, _ []byte) error {
			return errors.New("connection lost")
		})

		_, err = DeleteConfig(t, accId, nil)
		require.ErrorContains(t, err, "connection lost")

		resp, err = ReadConfig(t, accId)
		RequireNoRespError(t, resp, err)
		assert.NotNil(t, resp, "account should still exist")
		assert.NotNil(t, ReadAccountJwt(t, accId))
	})

	t.Run("delete proceeds when the account server is suspended", func(_t *testing.T) {
		n := abstractnats.NewMock(_t)
		defer n.AssertNoLingering(_t)
		t := testBackendWithNats(_t, n)

		accId := AccountId("op1", "acc1")
		SetupTestAccount(t, accId, nil)

		resp, err := WriteConfig(t, accId.operatorId().accountServerId(), map[string]any{
			"servers":  []string{"nats://localhost:4222"},
			"suspend":  true,
			"sync_now": false,
		})
		RequireNoRespError(t, resp, err)

		resp, err = DeleteConfig(t, accId, nil)
		RequireNoRespError(t, resp, err)
		AssertConfigDeleted(t, accId)
	})
}

func TestBackend_Account_SyncStatusDeleted(_t *testing.T) {
	t := testBackend(_t)
	b := t.Backend.(*backend)

	err := b.updateAccountSyncStatus(context.Background(), t, AccountId("op1", "missing"), nil)
	assert.NoError(t, err)
}
