// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package namespaces

import (
	"fmt"
	"testing"
	"time"

	vaulthttp "github.com/openbao/openbao/v2/internal/http"
	"github.com/openbao/openbao/v2/internal/vault"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNamespaceClusterAutoSeal verifies that a namespace protected by an auto
// seal is sealed and unsealed consistently on every node of a cluster, although
// its root key is never shared between nodes.
func TestNamespaceClusterAutoSeal(t *testing.T) {
	t.Parallel()

	cluster := vault.NewTestCluster(t, nil, &vault.TestClusterOptions{
		HandlerFunc: vaulthttp.Handler,
		NumCores:    3,
	})
	cluster.Start()
	defer cluster.Cleanup()

	// The seal state is read from each core directly, since requests to a
	// standby node may be forwarded to the active node.
	requireState := func(step string, sealed bool) {
		t.Helper()
		require.EventuallyWithT(t, func(collect *assert.CollectT) {
			for index, core := range cluster.Cores {
				if !assert.False(collect, core.Sealed(), "%s: core %v is sealed", step, index) {
					return
				}
				ns, _ := core.ResolveNamespaceFromRequest("auto", "sys/mounts")
				if !assert.NotNil(collect, ns, "%s: core %v", step, index) {
					return
				}
				assert.Equal(collect, sealed, core.NamespaceSealed(ns), "%s: core %v", step, index)
			}
		}, 25*time.Second, 100*time.Millisecond)
	}

	client := cluster.Cores[0].Client
	resp, err := client.Logical().Write("sys/namespaces/auto", map[string]any{
		"seal": fmt.Sprintf(`seal "static" {
	current_key_id = "key-a"
	current_key = "%064x"
}`, 1),
	})
	require.NoError(t, err)
	require.Len(t, resp.Data["recovery_key_shares"], 5)
	requireState("created on the active node", false)

	// Rotating the KMS key must not affect any node.
	_, err = client.Logical().Write("sys/namespaces/auto/config/seal", map[string]any{
		"seal": fmt.Sprintf(`seal "static" {
	current_key_id = "key-b"
	current_key = "%064x"
	previous_key_id = "key-a"
	previous_key = "%064x"
}`, 2, 1),
	})
	require.NoError(t, err)
	requireState("KMS key rotated", false)

	// Sealing and unsealing manually must propagate to all nodes.
	doSeal(t, client, "auto")
	requireState("manually sealed", true)
	for _, share := range resp.Data["recovery_key_shares"].([]any)[:3] {
		_, err := client.Logical().Write("sys/namespaces/auto/unseal", map[string]any{"key": share})
		require.NoError(t, err)
	}
	requireState("manually unsealed", false)

	// The namespace must remain usable after another node takes over.
	require.NoError(t, client.Sys().StepDown())
	requireState("leader changed", false)
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		mounts, err := cluster.Cores[1].Client.WithNamespace("auto").Sys().ListMounts()
		assert.NoError(collect, err)
		assert.NotEmpty(collect, mounts)
	}, 25*time.Second, 100*time.Millisecond)
}
