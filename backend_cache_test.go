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
}
