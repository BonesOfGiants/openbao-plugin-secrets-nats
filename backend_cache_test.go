package natsbackend

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackend_AccountNkeyCache(t *testing.T) {
	t.Run("lookups release the cache lock", func(_t *testing.T) {
		t := testBackend(_t)
		b := t.Backend.(*backend)

		accId := AccountId("op1", "acc1")
		SetupTestAccount(t, accId, nil)
		accPublicKey := ReadPublicKey(t, accId)

		// the first lookup misses and refreshes, the second is a cache hit
		for range 2 {
			name, ok := b.accountNameFromNkey(context.Background(), t, accId.operatorId(), accPublicKey)
			require.True(t, ok)
			assert.Equal(t, accId.acc, name)
		}

		_, ok := b.accountNameFromNkey(context.Background(), t, accId.operatorId(), "unknown")
		assert.False(t, ok)

		require.True(t, b.accCacheLock.TryLock(), "cache lock is still held")
		b.accCacheLock.Unlock()
	})

	t.Run("lookups ignore stale cache entries", func(_t *testing.T) {
		t := testBackend(_t)
		b := t.Backend.(*backend)

		accId := AccountId("op1", "acc1")
		SetupTestAccount(t, accId, nil)
		lookup := b.accountJwtLookupFunc(accId.operatorId())

		oldKey := ReadPublicKey(t, accId)
		token, err := lookup(oldKey)
		require.NoError(t, err)
		assert.Equal(t, ReadJwtString(t, accId), token)

		// rotation: the old key must no longer resolve
		resp, err := RotateKey(t, accId, nil)
		RequireNoRespError(t, resp, err)

		token, err = lookup(oldKey)
		require.NoError(t, err)
		assert.Empty(t, token)

		newKey := ReadPublicKey(t, accId)
		token, err = lookup(newKey)
		require.NoError(t, err)
		assert.Equal(t, ReadJwtString(t, accId), token)

		// deletion: the cached key must resolve to nothing rather than panic
		resp, err = DeleteConfig(t, accId, nil)
		RequireNoRespError(t, resp, err)

		token, err = lookup(newKey)
		require.NoError(t, err)
		assert.Empty(t, token)

		// recreating an account with the same name must not revive old keys
		resp, err = WriteConfig(t, accId, nil)
		RequireNoRespError(t, resp, err)

		token, err = lookup(newKey)
		require.NoError(t, err)
		assert.Empty(t, token)
	})
}
