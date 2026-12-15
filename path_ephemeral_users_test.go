package natsbackend

import (
	"context"
	"errors"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackend_EphemeralUser_Config(t *testing.T) {

	testCases := []struct {
		name     string
		data     map[string]any
		expected map[string]any
		err      error
	}{
		{
			name: "invalid jwt",
			data: map[string]any{
				"claims": fromUserClaims(
					&jwt.User{
						UserPermissionLimits: jwt.UserPermissionLimits{
							Permissions: jwt.Permissions{
								Pub: jwt.Permission{
									Allow: []string{""},
								},
							},
						},
					},
				),
			},
			err: errors.New(`validation error: subject cannot be empty`),
		},
		{
			name:     "default behavior",
			data:     map[string]any{},
			expected: map[string]any{},
		},
		{
			name: "ttl string",
			data: map[string]any{
				"creds_max_ttl":     "1h",
				"creds_default_ttl": "1h",
			},
			expected: map[string]any{
				"creds_max_ttl":     float64(3600),
				"creds_default_ttl": float64(3600),
			},
		},
		{
			name: "ttl int",
			data: map[string]any{
				"creds_max_ttl":     3600,
				"creds_default_ttl": 3600,
			},
			expected: map[string]any{
				"creds_max_ttl":     float64(3600),
				"creds_default_ttl": float64(3600),
			},
		},
		{
			name: "default signing key",
			data: map[string]any{
				"default_signing_key": "sk1",
			},
			expected: map[string]any{
				"default_signing_key": "sk1",
			},
		},
		{
			name: "allowed signing keys",
			data: map[string]any{
				"allowed_signing_keys": "sk2,sk3",
			},
			expected: map[string]any{
				"allowed_signing_keys": []string{"sk2", "sk3"},
			},
		},
		{
			name: "set basic claims",
			data: map[string]any{
				"claims": map[string]any{},
			},
			expected: map[string]any{
				"claims": map[string]any{},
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
			},
		},
		{
			name: "set complex claims",
			data: map[string]any{
				"claims": fromUserClaims(
					&jwt.User{
						UserPermissionLimits: jwt.UserPermissionLimits{
							Permissions: jwt.Permissions{
								Pub: jwt.Permission{
									Allow: []string{"test-subject"},
								},
							},
						},
						GenericFields: jwt.GenericFields{
							Tags: jwt.TagList{"k1:v1"},
						},
					},
				),
			},
			expected: map[string]any{
				"claims": fromUserClaims(
					&jwt.User{
						UserPermissionLimits: jwt.UserPermissionLimits{
							Permissions: jwt.Permissions{
								Pub: jwt.Permission{
									Allow: []string{"test-subject"},
								},
							},
						},
						GenericFields: jwt.GenericFields{
							Tags: jwt.TagList{"k1:v1"},
						},
					},
				),
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(_t *testing.T) {
			t := testBackend(_t)

			// create config
			id := UserId("op1", "acc1", "u1")
			SetupTestAccount(t, id.accountId(), nil)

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

			// delete config
			resp, err = DeleteConfig(t, id, nil)
			RequireNoRespError(t, resp, err)

			// ensure nkey is deleted
			resp, err = ReadNkeyRaw(t, id)
			RequireNoRespError(t, resp, err)
			assert.Nil(t, resp)

			// ensure config is deleted
			resp, err = ReadConfig(t, id)
			RequireNoRespError(t, resp, err)
			assert.Nil(t, resp)
		})
	}

	t.Run("list", func(_t *testing.T) {
		t := testBackend(_t)

		accId := AccountId("op1", "acc1")
		SetupTestAccount(t, accId, nil)

		uid1 := accId.ephemeralUserId("user1")
		uid2 := accId.ephemeralUserId("user2")
		uid3 := accId.ephemeralUserId("user3")

		resp, err := WriteConfig(t, uid1, nil)
		RequireNoRespError(t, resp, err)
		resp, err = WriteConfig(t, uid2, nil)
		RequireNoRespError(t, resp, err)
		resp, err = WriteConfig(t, uid3, nil)
		RequireNoRespError(t, resp, err)

		// config
		resp, err = ListPath(t, accId.ephemeralUserConfigPrefix())
		RequireNoRespError(t, resp, err)

		assert.ElementsMatch(t, []string{"user1", "user2", "user3"}, resp.Data["keys"])
	})

	t.Run("existence check", func(_t *testing.T) {
		t := testBackend(_t)

		id := EphemeralUserId("op1", "acc1", "user1")
		SetupTestUser(t, id, nil)

		hasCheck, found, err := ExistenceCheckConfig(t, id)
		assert.NoError(t, err)
		assert.True(t, hasCheck, "existence check not found")
		assert.True(t, found, "item not found")
	})
}

func TestBackend_EphemeralUser_List(t *testing.T) {
	paths := []string{
		ephemeralUsersPathPrefix,
		ephemeralCredsPathPrefix,
	}

	for _, path := range paths {
		t.Run(path, func(_t *testing.T) {
			t := testBackend(_t)

			accId := AccountId("op1", "acc1")

			user1 := accId.ephemeralUserId("user1")
			SetupTestUser(t, user1, nil)

			user2 := accId.ephemeralUserId("user2")
			SetupTestUser(t, user2, nil)

			user3 := accId.ephemeralUserId("user3")
			SetupTestUser(t, user3, nil)

			req := &logical.Request{
				Operation: logical.ListOperation,
				Path:      path + accId.op + "/" + accId.acc,
				Storage:   t,
				Data:      map[string]any{},
			}
			resp, err := t.HandleRequest(context.Background(), req)
			RequireNoRespError(t, resp, err)

			require.Contains(t, resp.Data, "keys")
			assert.ElementsMatch(t, []string{"user1", "user2", "user3"}, resp.Data["keys"])
		})
	}
}

func TestBackend_EphemeralUser_Claims(t *testing.T) {
	t.Run("clear existing claims", func(_t *testing.T) {
		t := testBackend(_t)

		userId := EphemeralUserId("op1", "acc1", "user1")
		SetupTestUser(t, userId, map[string]any{
			"claims": map[string]any{
				"tags": []any{"test-tag"},
			},
		})

		WriteConfig(t, userId, map[string]any{
			"claims": nil,
		})

		resp, err := ReadConfig(t, userId)
		RequireNoRespError(t, resp, err)

		assert.NotContains(t, resp.Data, "claims")
	})
}

func TestBackend_EphemeralUser_InvalidClaimsNotStored(t *testing.T) {
	invalidClaims := map[string]any{
		"src": []string{"not-a-cidr"},
	}

	t.Run("new user", func(_t *testing.T) {
		t := testBackend(_t)

		id := EphemeralUserId("op1", "acc1", "user1")
		SetupTestAccount(t, id.accountId(), nil)

		resp, err := WriteConfig(t, id, map[string]any{"claims": invalidClaims})
		require.NoError(t, err)
		require.True(t, resp.IsError())

		resp, err = ReadConfig(t, id)
		RequireNoRespError(t, resp, err)
		assert.Nil(t, resp, "user should not have been created")
	})

	t.Run("existing user", func(_t *testing.T) {
		t := testBackend(_t)

		id := EphemeralUserId("op1", "acc1", "user1")
		SetupTestUser(t, id, map[string]any{
			"claims": map[string]any{"tags": []string{"tag1"}},
		})

		resp, err := WriteConfig(t, id, map[string]any{"claims": invalidClaims})
		require.NoError(t, err)
		require.True(t, resp.IsError())

		resp, err = ReadConfig(t, id)
		RequireNoRespError(t, resp, err)
		assert.Equal(t, map[string]any{"tags": []any{"tag1"}}, resp.Data["claims"])
	})
}
