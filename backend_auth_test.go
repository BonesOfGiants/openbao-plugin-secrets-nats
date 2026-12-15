package natsbackend

import (
	"testing"

	"github.com/nats-io/jwt/v2"
	nats "github.com/nats-io/nats.go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackend_AccountServerUserPermissions(_t *testing.T) {
	t := testBackend(_t)
	b := t.Backend.(*backend)

	id := AccountServerId("op1")
	SetupTestOperator(t, id.operatorId(), nil)

	resp, err := WriteConfig(t, id, map[string]any{
		"servers": []string{"nats://localhost:4222"},
		"suspend": true,
	})
	RequireNoRespError(t, resp, err)

	authCb, err := b.createAuthCallback(id)
	require.NoError(t, err)

	opts := nats.GetDefaultOptions()
	require.NoError(t, authCb(&opts))

	userJwt, err := opts.UserJWT()
	require.NoError(t, err)

	claims, err := jwt.DecodeUserClaims(userJwt)
	require.NoError(t, err)

	// replies to lookups go to server inboxes outside the publish allow list
	require.NotNil(t, claims.Resp, "lookup replies need a response permission")
	assert.Equal(t, 1, claims.Resp.MaxMsgs)
}
