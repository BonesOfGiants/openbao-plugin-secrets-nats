package accountserver

import (
	"encoding/json"
	"testing"

	"github.com/bonesofgiants/openbao-plugin-secrets-nats/pkg/abstractnats"
	"github.com/hashicorp/go-hclog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestServer(t *testing.T, n abstractnats.MockNatsConnection) *AccountServer {
	t.Helper()

	srv, err := NewAccountServer(Config{
		Operator:             "op1",
		EnableAccountUpdates: true,
	}, nil, hclog.NewNullLogger(), n)
	require.NoError(t, err)

	return srv
}

func TestAccountServer_UpdateAccount(t *testing.T) {
	t.Run("a response succeeds", func(t *testing.T) {
		n := abstractnats.NewMock(t)
		defer n.AssertNoLingering(t)

		sub := n.ExpectInboxSubscription()
		n.ExpectPublish(SysClaimsUpdateSubject, func(_ abstractnats.MockNatsConnection, _, _ string, _ []byte) error {
			msg, err := json.Marshal(&ServerAPIClaimUpdateResponse{
				Data: &ClaimUpdateStatus{Account: "A", Code: 200},
			})
			require.NoError(t, err)
			sub.Reply("", msg)
			return nil
		})

		assert.NoError(t, newTestServer(t, n).UpdateAccount("token"))
	})

	t.Run("an error response fails", func(t *testing.T) {
		n := abstractnats.NewMock(t)
		defer n.AssertNoLingering(t)

		sub := n.ExpectInboxSubscription()
		n.ExpectPublish(SysClaimsUpdateSubject, func(_ abstractnats.MockNatsConnection, _, _ string, _ []byte) error {
			msg, err := json.Marshal(&ServerAPIClaimUpdateResponse{
				Error: &ClaimUpdateError{Account: "A", Code: 400, Description: "bad jwt"},
			})
			require.NoError(t, err)
			sub.Reply("", msg)
			return nil
		})

		assert.ErrorContains(t, newTestServer(t, n).UpdateAccount("token"), "bad jwt")
	})

	t.Run("no response fails", func(t *testing.T) {
		n := abstractnats.NewMock(t)
		defer n.AssertNoLingering(t)

		n.ExpectInboxSubscription()
		n.ExpectPublish(SysClaimsUpdateSubject, func(_ abstractnats.MockNatsConnection, _, _ string, _ []byte) error {
			return nil
		})

		assert.ErrorIs(t, newTestServer(t, n).UpdateAccount("token"), ErrNoResponders)
	})
}
