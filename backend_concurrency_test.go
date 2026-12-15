package natsbackend

import (
	"context"
	"sync"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackend_ConcurrentWrites(_t *testing.T) {
	t := testBackend(_t)

	accId := AccountId("op1", "acc1")
	SetupTestAccount(t, accId, nil)

	const writers = 20
	subjects := make([]string, writers)
	for i := range subjects {
		subjects[i] = createUserSubject(t)
	}

	var wg sync.WaitGroup
	for _, sub := range subjects {
		wg.Go(func() {
			resp, err := t.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.CreateOperation,
				Path:      accId.revocationId(sub).configPath(),
				Storage:   t,
				Data:      map[string]any{},
			})
			assert.NoError(t, err)
			assert.False(t, resp != nil && resp.IsError(), "unexpected error response: %v", resp)
		})
	}
	wg.Wait()

	// every revocation must make it into the final account jwt
	revocations := ReadAccountJwt(t, accId).Revocations
	require.Len(t, revocations, writers)
	for _, sub := range subjects {
		assert.Contains(t, revocations, sub)
	}
}
