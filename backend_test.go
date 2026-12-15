package natsbackend

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/bonesofgiants/openbao-plugin-secrets-nats/pkg/abstractnats"
	"github.com/bonesofgiants/openbao-plugin-secrets-nats/pkg/accountserver"
	"github.com/nats-io/jwt/v2"
	nats "github.com/nats-io/nats.go"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

/*
todo: list of things that still need tests:
- account server network error handling
- test partial updates
	- [ ] operator
	- [ ] account server
	- [ ] account
	- [ ] account import
	- [ ] user
	- [ ] eph user
- import fields: token, local_subject, share, allow_trace
*/

func testFactory(ctx context.Context, conf *logical.BackendConfig, n abstractnats.MockNatsConnection) (logical.Backend, error) {
	b := Backend()
	if n != nil {
		b.NatsConnectionFunc = n.ValidateConnection
	} else {
		b.NatsConnectionFunc = func(_ []string, _ ...nats.Option) (abstractnats.NatsConnection, error) {
			return nil, errors.New(`must pass a nats mock to create nats connections in unit tests`)
		}
	}

	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}

	return b, nil
}

type testContext struct {
	testing.TB
	logical.Backend
	logical.Storage
}

func testBackend(tb testing.TB) testContext {
	tb.Helper()

	config := logical.TestBackendConfig()
	config.System = logical.TestSystemView()
	config.StorageView = &logical.InmemStorage{}

	b, err := testFactory(context.Background(), config, nil)
	if err != nil {
		tb.Fatal(err)
	}

	b.Initialize(context.Background(), &logical.InitializationRequest{
		Storage: config.StorageView,
	})

	return testContext{
		TB:      tb,
		Backend: b,
		Storage: config.StorageView,
	}
}

func testBackendWithNats(tb testing.TB, n abstractnats.MockNatsConnection) testContext {
	tb.Helper()

	return testBackendWithStorage(tb, n, &logical.InmemStorage{})
}

// testBackendWithTxStorage creates a backend whose storage supports
// transactions, like OpenBao's raft storage, so that writes made in a
// transaction are only visible to other readers once committed.
func testBackendWithTxStorage(tb testing.TB, n abstractnats.MockNatsConnection) testContext {
	tb.Helper()

	physicalStorage, err := inmem.NewInmem(nil, nil)
	require.NoError(tb, err)

	storage := logical.NewLogicalStorage(physicalStorage)
	_, ok := storage.(logical.TransactionalStorage)
	require.True(tb, ok, "storage should be transactional")

	return testBackendWithStorage(tb, n, storage)
}

func testBackendWithStorage(tb testing.TB, n abstractnats.MockNatsConnection, storage logical.Storage) testContext {
	tb.Helper()

	config := logical.TestBackendConfig()
	config.System = logical.TestSystemView()
	config.StorageView = storage

	b, err := testFactory(context.Background(), config, n)
	if err != nil {
		tb.Fatal(err)
	}

	b.Initialize(context.Background(), &logical.InitializationRequest{
		Storage: config.StorageView,
	})

	return testContext{
		TB:      tb,
		Backend: b,
		Storage: config.StorageView,
	}
}

func TickPeriodic(t testContext) error {
	_, err := t.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.RollbackOperation,
		// pass the storage itself, so that a transactional storage is used as such
		Storage: t.Storage,
	})

	return err
}

func RequireNoRespError(t testContext, resp *logical.Response, err error) {
	t.Helper()

	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err: %s; resp: %#v\n", err, resp)
	}
}

func unmarshalToMap(i json.RawMessage) map[string]any {
	var out map[string]any
	err := json.Unmarshal(i, &out)
	if err != nil {
		panic(err)
	}
	return out
}

func SetupTestOperator(t testContext, id operatorId, data map[string]any) *logical.Response {
	t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	// create operator
	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      id.configPath(),
		Storage:   t,
		Data:      data,
	}
	resp, err := t.HandleRequest(context.Background(), req)
	RequireNoRespError(t, resp, err)

	return resp
}

func SetupTestAccount(t testContext, id accountId, data map[string]any) *logical.Response {
	t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	// create operator
	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      id.operatorId().configPath(),
		Storage:   t,
		Data:      map[string]any{},
	}
	resp, err := t.HandleRequest(context.Background(), req)
	RequireNoRespError(t, resp, err)

	// create account
	req.Path = id.configPath()
	req.Data = data
	resp, err = t.HandleRequest(context.Background(), req)
	RequireNoRespError(t, resp, err)

	return resp
}

func SetupTestUser(t testContext, id userPather, data map[string]any) {
	t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	// create operator
	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      id.operatorId().configPath(),
		Storage:   t,
		Data:      map[string]any{},
	}
	resp, err := t.HandleRequest(context.Background(), req)
	RequireNoRespError(t, resp, err)

	// create account
	req.Path = id.accountId().configPath()
	resp, err = t.HandleRequest(context.Background(), req)
	RequireNoRespError(t, resp, err)

	// create user
	req.Path = id.configPath()
	req.Data = data
	resp, err = t.HandleRequest(context.Background(), req)
	RequireNoRespError(t, resp, err)
}

func ReadJwt[T jwt.Claims](t testContext, id jwtPather) T {
	t.Helper()

	req := &logical.Request{
		Path:      id.jwtPath(),
		Operation: logical.ReadOperation,
		Storage:   t,
		Data:      map[string]any{},
	}
	resp, err := t.HandleRequest(context.Background(), req)
	RequireNoRespError(t, resp, err)

	jwtRaw, ok := resp.Data["jwt"]
	require.True(t, ok)
	require.IsType(t, "", jwtRaw)

	rawClaims, err := jwt.Decode(jwtRaw.(string))
	require.NoError(t, err)

	claims, ok := rawClaims.(T)
	require.True(t, ok)

	return claims
}

func ReadOperatorJwt(t testContext, id operatorId) *jwt.OperatorClaims {
	t.Helper()

	return ReadJwt[*jwt.OperatorClaims](t, id)
}

func ReadAccountJwt(t testContext, id accountId) *jwt.AccountClaims {
	t.Helper()

	return ReadJwt[*jwt.AccountClaims](t, id)
}

func ReadJwtString(t testContext, id jwtPather) string {
	t.Helper()

	req := &logical.Request{
		Path:      id.jwtPath(),
		Operation: logical.ReadOperation,
		Storage:   t,
		Data:      map[string]any{},
	}
	resp, err := t.HandleRequest(context.Background(), req)
	RequireNoRespError(t, resp, err)

	jwtRaw, ok := resp.Data["jwt"]
	require.True(t, ok)
	require.IsType(t, "", jwtRaw)

	return jwtRaw.(string)
}

func ReadJwtRaw(t testContext, id jwtPather) (*logical.Response, error) {
	t.Helper()

	return t.HandleRequest(context.Background(), &logical.Request{
		Path:      id.jwtPath(),
		Operation: logical.ReadOperation,
		Storage:   t,
		Data:      map[string]any{},
	})
}

func ReadNkeyRaw(t testContext, id nkeyPather) (*logical.Response, error) {
	t.Helper()

	return t.HandleRequest(context.Background(), &logical.Request{
		Path:      id.nkeyPath(),
		Operation: logical.ReadOperation,
		Storage:   t,
		Data:      map[string]any{},
	})
}

func ReadPublicKey(t testContext, id nkeyPather) string {
	t.Helper()

	// check the jwt
	req := &logical.Request{
		Path:      id.nkeyPath(),
		Operation: logical.ReadOperation,
		Storage:   t,
		Data:      map[string]any{},
	}
	resp, err := t.HandleRequest(context.Background(), req)
	RequireNoRespError(t, resp, err)

	publicKey, ok := resp.Data["public_key"]
	require.True(t, ok)

	return publicKey.(string)
}

func UpdateConfig(t testContext, id configPather, data map[string]any) (*logical.Response, error) {
	if data == nil {
		data = map[string]any{}
	}

	return t.HandleRequest(context.Background(), &logical.Request{
		Path:      id.configPath(),
		Operation: logical.UpdateOperation,
		Storage:   t,
		Data:      data,
	})
}

func WriteConfig(t testContext, id configPather, data map[string]any) (*logical.Response, error) {
	t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	return t.HandleRequest(context.Background(), &logical.Request{
		Path:      id.configPath(),
		Operation: logical.CreateOperation,
		Storage:   t,
		Data:      data,
	})
}

func ReadConfig(t testContext, id configPather) (*logical.Response, error) {
	t.Helper()

	return t.HandleRequest(context.Background(), &logical.Request{
		Path:      id.configPath(),
		Operation: logical.ReadOperation,
		Storage:   t,
		Data:      map[string]any{},
	})
}

func ListPath(t testContext, path string) (*logical.Response, error) {
	t.Helper()

	return t.HandleRequest(context.Background(), &logical.Request{
		Path:      path,
		Operation: logical.ListOperation,
		Storage:   t,
		Data:      map[string]any{},
	})
}

func DeleteConfig(t testContext, id configPather, data map[string]any) (*logical.Response, error) {
	t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	return t.HandleRequest(context.Background(), &logical.Request{
		Path:      id.configPath(),
		Operation: logical.DeleteOperation,
		Storage:   t,
		Data:      map[string]any{},
	})
}

func ExistenceCheckConfig(t testContext, id configPather) (bool, bool, error) {
	t.Helper()

	return t.HandleExistenceCheck(context.Background(), &logical.Request{
		Path:      id.configPath(),
		Operation: logical.CreateOperation,
		Storage:   t,
		Data:      map[string]any{},
	})
}

func ExistenceCheckPath(t testContext, path string) (bool, bool, error) {
	t.Helper()

	return t.HandleExistenceCheck(context.Background(), &logical.Request{
		Path:      path,
		Operation: logical.CreateOperation,
		Storage:   t,
		Data:      map[string]any{},
	})
}

func AssertConfigDeleted(t testContext, id configPather) {
	t.Helper()

	resp, err := ReadConfig(t, id)
	RequireNoRespError(t, resp, err)
	assert.Nilf(t, resp, "Expected %q not to exist", id.configPath())
}

func AssertJwtDeleted(t testContext, id jwtPather) {
	t.Helper()

	resp, err := ReadJwtRaw(t, id)
	RequireNoRespError(t, resp, err)
	assert.Nilf(t, resp, "Expected %q not to exist", id.jwtPath())
}

func AssertNKeyDeleted(t testContext, id nkeyPather) {
	t.Helper()

	resp, err := ReadNkeyRaw(t, id)
	RequireNoRespError(t, resp, err)
	assert.Nilf(t, resp, "Expected %q not to exist", id.nkeyPath())
}

func ReadCreds(t testContext, id credsPather, data map[string]any) (*logical.Response, error) {
	t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	return t.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      id.credsPath(),
		Storage:   t,
		Data:      data,
	})
}

// RevokeCreds revokes the lease attached to a creds response. The secret's
// internal data is round-tripped through JSON, as OpenBao does when it
// persists leases.
func RevokeCreds(t testContext, credsResp *logical.Response) (*logical.Response, error) {
	t.Helper()

	raw, err := json.Marshal(credsResp.Secret)
	require.NoError(t, err)

	var secret logical.Secret
	require.NoError(t, json.Unmarshal(raw, &secret))

	return t.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.RevokeOperation,
		Storage:   t,
		Secret:    &secret,
	})
}

func ReadEphemeralCreds(t testContext, id ephemeralUserId, session string, data map[string]any) (*logical.Response, error) {
	t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	return t.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      id.ephemeralCredsPath(session),
		Storage:   t,
		Data:      data,
	})
}

func RotateKey(t testContext, id rotatePather, data map[string]any) (*logical.Response, error) {
	t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	return t.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      id.rotatePath(),
		Storage:   t,
		Data:      data,
	})
}

func ExpectUpdateSync(t testContext, m abstractnats.MockNatsConnection, outJwt *string) {
	t.Helper()

	sub := m.ExpectInboxSubscription()
	m.ExpectPublish(accountserver.SysClaimsUpdateSubject, func(_ abstractnats.MockNatsConnection, subj, reply string, data []byte) error {
		t.Helper()

		assert.Equal(t, sub.Subject(), reply, "reply inbox does not match")
		if outJwt != nil {
			*outJwt = string(data)
		}

		msg := &accountserver.ServerAPIClaimUpdateResponse{}

		msgBytes, err := json.Marshal(msg)
		require.NoError(t, err)

		sub.Reply("", msgBytes)

		return nil
	})
}

func ExpectUpdateSyncErr(t testContext, m abstractnats.MockNatsConnection, err error) {
	t.Helper()

	sub := m.ExpectInboxSubscription()
	m.ExpectPublish(accountserver.SysClaimsUpdateSubject, func(_ abstractnats.MockNatsConnection, subj, reply string, data []byte) error {
		t.Helper()

		assert.Equal(t, sub.Subject(), reply, "reply inbox does not match")

		return err
	})
}

func ExpectDeleteSync(t testContext, m abstractnats.MockNatsConnection, operatorKey, accountKey string) {
	t.Helper()

	sub := m.ExpectInboxSubscription()
	m.ExpectPublish(accountserver.SysClaimsDeleteSubject, func(_ abstractnats.MockNatsConnection, subj, reply string, data []byte) error {
		t.Helper()

		assert.Equal(t, sub.Subject(), reply, "reply inbox does not match")

		claims, err := jwt.DecodeGeneric(string(data))
		require.NoError(t, err)

		assert.Equal(t, operatorKey, claims.Issuer)
		assert.Equal(t, operatorKey, claims.Subject)
		assert.Contains(t, claims.Data["accounts"], accountKey)

		msg := &accountserver.ServerAPIClaimUpdateResponse{}

		msgBytes, err := json.Marshal(msg)
		require.NoError(t, err)

		sub.Reply("", msgBytes)

		return nil
	})
}

func ReadServerConfigRaw(t testContext, id operatorId, data map[string]any) (*logical.Response, error) {
	t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	resp, err := t.HandleRequest(context.Background(), &logical.Request{
		Path:      id.generateServerConfigPath(),
		Operation: logical.ReadOperation,
		Storage:   t,
		Data:      data,
	})
	return resp, err
}

func ReadServerConfig(t testContext, id operatorId, data map[string]any) string {
	t.Helper()

	resp, err := ReadServerConfigRaw(t, id, data)
	RequireNoRespError(t, resp, err)

	conf, ok := resp.Data["config"]
	require.True(t, ok)
	require.IsType(t, "", conf)

	return conf.(string)
}

func ReadServerConfigJson(t testContext, id operatorId, data map[string]any) map[string]any {
	t.Helper()

	if data == nil {
		data = map[string]any{}
	}

	data["format"] = "json"

	config := ReadServerConfig(t, id, data)

	var parsedConf map[string]any
	err := json.Unmarshal([]byte(config), &parsedConf)
	require.NoError(t, err)

	return parsedConf
}

// Converts operator claims into map[string]any.
// If the conversion fails, panic.
func fromOperatorClaims(claims *jwt.Operator) map[string]any {
	data, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}

	return unmarshalToMap(data)
}

// Converts account claims into map[string]any.
// If the conversion fails, panic.
func fromAccountClaims(claims *jwt.Account) map[string]any {
	data, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}

	return unmarshalToMap(data)
}

// Converts user claims into map[string]any.
// If the conversion fails, panic.
func fromUserClaims(claims *jwt.User) map[string]any {
	data, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}

	return unmarshalToMap(data)
}
