// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCreateStaticNamespace creates the namespace foo/ protected by the
// static wrapper, using the key "test-key" derived from seed 1.
func testCreateStaticNamespace(t *testing.T, c *Core) *namespace.Namespace {
	t.Helper()
	rootCtx := namespace.RootContext(context.Background())

	req := logical.TestRequest(t, logical.UpdateOperation, "namespaces/foo")
	req.Data["seal"] = testStaticSealStanza("")
	_, err := c.systemBackend.HandleRequest(rootCtx, req)
	require.NoError(t, err)

	ns, err := c.namespaceStore.GetNamespaceByPath(rootCtx, "foo/")
	require.NoError(t, err)
	require.NotNil(t, ns)
	return ns
}

// testWriteNamespaceWrapperConfig overwrites the stored seal wrapper
// configuration of a namespace, which lives under its parent barrier.
func testWriteNamespaceWrapperConfig(t *testing.T, c *Core, ns *namespace.Namespace, keyID, key string) {
	t.Helper()
	buf, err := json.Marshal(map[string]string{
		"current_key_id": keyID,
		"current_key":    key,
	})
	require.NoError(t, err)

	parentPath, _ := ns.ParentPath()
	parentBarrier := c.sealManager.NamespaceBarrierByLongestPrefix(parentPath)
	require.NoError(t, parentBarrier.Put(context.Background(), &logical.StorageEntry{
		Key:   NamespaceStoragePathPrefix(ns) + namespaceSealWrapperConfigPath,
		Value: buf,
	}))
}

func TestNamespaceStore_AutoUnsealRetry(t *testing.T) {
	tests := []struct {
		name string
		// breakConfig makes the auto seal of the namespace unusable at the
		// next boot, as an unreachable seal wrapper would.
		breakConfig func(t *testing.T, c *Core, ns *namespace.Namespace)
		// manuallySealed seals the namespace manually before the restart.
		manuallySealed bool
		// fixViaAPI restores a working configuration through the config/seal
		// endpoint instead of writing it to storage directly.
		fixViaAPI bool
	}{
		{
			name: "stored keys cannot be decrypted",
			breakConfig: func(t *testing.T, c *Core, ns *namespace.Namespace) {
				testWriteNamespaceWrapperConfig(t, c, ns, "test-key", fmt.Sprintf("%064x", 9))
			},
		},
		{
			name: "wrapper cannot be configured",
			breakConfig: func(t *testing.T, c *Core, ns *namespace.Namespace) {
				testWriteNamespaceWrapperConfig(t, c, ns, "test-key", "")
			},
			fixViaAPI: true,
		},
		{
			name: "manually sealed namespace stays sealed",
			breakConfig: func(t *testing.T, c *Core, ns *namespace.Namespace) {
				testWriteNamespaceWrapperConfig(t, c, ns, "test-key", "")
			},
			manuallySealed: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, rootShares, root := TestCoreUnsealed(t)
			rootCtx := namespace.RootContext(context.Background())
			ns := testCreateStaticNamespace(t, c)
			nsCtx := namespace.ContextWithNamespace(rootCtx, ns)

			// Store some data in the namespace.
			req := logical.TestRequest(t, logical.UpdateOperation, "sys/mounts/secret")
			req.ClientToken = root
			req.Data["type"] = "kv"
			_, err := c.HandleRequest(nsCtx, req)
			require.NoError(t, err)
			req = logical.TestRequest(t, logical.UpdateOperation, "secret/foo")
			req.ClientToken = root
			req.Data["value"] = "bar"
			_, err = c.HandleRequest(nsCtx, req)
			require.NoError(t, err)

			if tt.manuallySealed {
				require.NoError(t, c.namespaceStore.SealNamespace(rootCtx, "foo"))
			}
			tt.breakConfig(t, c, ns)

			// Restart: the root namespace must unseal despite the namespace
			// auto seal failing, and the namespace must stay sealed.
			require.NoError(t, TestCoreSeal(c))
			// A real restart starts with no namespace seal in memory; drop the
			// one built before, which would otherwise still work.
			c.sealManager.RemoveNamespace(ns)
			for _, key := range rootShares {
				_, err := TestCoreUnseal(c, key)
				require.NoError(t, err)
			}
			require.False(t, c.Sealed(), "root namespace must unseal")

			ns, err = c.namespaceStore.GetNamespaceByPath(rootCtx, "foo/")
			require.NoError(t, err)
			require.NotNil(t, ns)
			require.True(t, c.NamespaceSealed(ns), "namespace must stay sealed")

			status, err := c.sealManager.SealStatus(rootCtx, ns)
			require.NoError(t, err)
			require.True(t, status.Sealed)
			require.Equal(t, "static", status.Type)

			// While the seal wrapper is still unusable, a retry leaves it pending.
			require.Equal(t, 1, c.namespaceStore.retryPendingAutoUnseal(rootCtx))
			require.True(t, c.NamespaceSealed(ns))

			// Once the seal wrapper works again, the retry unseals the namespace and
			// its data is available again.
			if tt.fixViaAPI {
				req := logical.TestRequest(t, logical.UpdateOperation, "namespaces/foo/config/seal")
				req.Data["seal"] = testStaticSealStanza("")
				_, err := c.systemBackend.HandleRequest(rootCtx, req)
				require.NoError(t, err)
			} else {
				testWriteNamespaceWrapperConfig(t, c, ns, "test-key", fmt.Sprintf("%064x", 1))
			}
			require.Equal(t, 0, c.namespaceStore.retryPendingAutoUnseal(rootCtx))
			require.Empty(t, c.sealManager.PendingAutoUnseal())
			if tt.manuallySealed {
				require.True(t, c.NamespaceSealed(ns), "manually sealed namespace must stay sealed")
				return
			}
			require.False(t, c.NamespaceSealed(ns), "namespace must be unsealed after retry")

			req = logical.TestRequest(t, logical.ReadOperation, "secret/foo")
			req.ClientToken = root
			resp, err := c.HandleRequest(namespace.ContextWithNamespace(rootCtx, ns), req)
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.Equal(t, "bar", resp.Data["value"])
		})
	}
}

// TestNamespaceStore_AutoSealChildOfShamirNamespace verifies that unsealing a
// Shamir namespace fully loads its auto seal child, or leaves the child sealed
// and pending when its seal wrapper cannot be used.
func TestNamespaceStore_AutoSealChildOfShamirNamespace(t *testing.T) {
	tests := []struct {
		name         string
		breakChild   bool
		wantUnsealed bool
	}{
		{name: "child is unsealed with its mounts", wantUnsealed: true},
		{name: "child stays sealed and pending", breakChild: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _, root := TestCoreUnsealed(t)
			rootCtx := namespace.RootContext(context.Background())

			parent := &namespace.Namespace{Path: "parent/"}
			keys := TestCoreCreateUnsealedNamespaces(t, c, parent)["parent/"]
			parent, err := c.namespaceStore.GetNamespaceByPath(rootCtx, "parent/")
			require.NoError(t, err)
			parentCtx := namespace.ContextWithNamespace(rootCtx, parent)

			req := logical.TestRequest(t, logical.UpdateOperation, "namespaces/child")
			req.Data["seal"] = testStaticSealStanza("")
			_, err = c.systemBackend.HandleRequest(parentCtx, req)
			require.NoError(t, err)
			child, err := c.namespaceStore.GetNamespaceByPath(rootCtx, "parent/child/")
			require.NoError(t, err)
			require.NotNil(t, child)

			require.NoError(t, c.namespaceStore.SealNamespace(rootCtx, "parent"))
			c.sealManager.RemoveNamespace(child)
			if tt.breakChild {
				// The child configuration lives under the parent barrier, so
				// it is changed while the parent is briefly unsealed.
				testUnsealNamespaceWithKeys(t, c, parent, keys)
				testWriteNamespaceWrapperConfig(t, c, child, "test-key", "")
				require.NoError(t, c.namespaceStore.SealNamespace(rootCtx, "parent"))
				c.sealManager.RemoveNamespace(child)
			}

			testUnsealNamespaceWithKeys(t, c, parent, keys)
			require.False(t, c.NamespaceSealed(parent), "parent must be unsealed")

			child, err = c.namespaceStore.GetNamespaceByPath(rootCtx, "parent/child/")
			require.NoError(t, err)
			require.NotNil(t, child)
			require.Equal(t, !tt.wantUnsealed, c.NamespaceSealed(child))
			require.Equal(t, !tt.wantUnsealed, len(c.sealManager.PendingAutoUnseal()) == 1)

			req = logical.TestRequest(t, logical.ReadOperation, "sys/mounts")
			req.ClientToken = root
			resp, err := c.HandleRequest(namespace.ContextWithNamespace(rootCtx, child), req)
			if !tt.wantUnsealed {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Contains(t, resp.Data, "sys/")
		})
	}
}

// testUnsealNamespaceWithKeys unseals a Shamir namespace with its key shares.
func testUnsealNamespaceWithKeys(t *testing.T, c *Core, ns *namespace.Namespace, keys [][]byte) {
	t.Helper()
	for _, key := range keys {
		unsealed, err := TestNamespaceUnseal(c, ns, key)
		require.NoError(t, err)
		if unsealed {
			return
		}
	}
	t.Fatalf("namespace %q was not unsealed", ns.Path)
}

// TestNamespaceStore_AutoUnsealLoadFailure verifies that a namespace sealed
// again because its mounts failed to load is still retried, even if a concurrent
// attempt cleared it from the pending namespaces meanwhile.
func TestNamespaceStore_AutoUnsealLoadFailure(t *testing.T) {
	tests := []struct {
		name          string
		corruptMounts bool
	}{
		{name: "loaded namespace is no longer pending"},
		{name: "namespace that failed to load is pending again", corruptMounts: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _, _ := TestCoreUnsealed(t)
			s := c.namespaceStore
			rootCtx := namespace.RootContext(context.Background())
			ns := testCreateStaticNamespace(t, c)

			if tt.corruptMounts {
				view := c.NamespaceView(ns)
				mounts, err := view.List(rootCtx, coreMountConfigPath+"/")
				require.NoError(t, err)
				require.NotEmpty(t, mounts)
				require.NoError(t, view.Put(rootCtx, &logical.StorageEntry{
					Key:   coreMountConfigPath + "/" + mounts[0],
					Value: []byte("{not valid json}"),
				}))
			}

			s.lock.Lock()
			require.NoError(t, s.sealNamespaceLocked(rootCtx, ns))
			s.lock.Unlock()

			// The namespace is not in the pending ones, as if a concurrent
			// attempt had cleared it.
			pending := &pendingAutoUnseal{ns: ns, sealConfig: *c.sealManager.autoSealConfig(ns.UUID)}
			err := s.retryAutoUnseal(rootCtx, ns.UUID, pending)
			require.Equal(t, tt.corruptMounts, err != nil)
			require.Equal(t, tt.corruptMounts, c.NamespaceSealed(ns))
			if tt.corruptMounts {
				require.Contains(t, c.sealManager.PendingAutoUnseal(), ns.UUID)
			} else {
				require.Empty(t, c.sealManager.PendingAutoUnseal())
			}
		})
	}
}

// TestNamespaceStore_AutoUnsealTeardown verifies that a teardown of the node
// does not wait for a running auto unseal, whose result is then discarded.
func TestNamespaceStore_AutoUnsealTeardown(t *testing.T) {
	tests := []struct {
		name     string
		teardown bool
	}{
		{name: "namespace is unsealed once the state lock is released"},
		{name: "namespace stays sealed after a teardown", teardown: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _, _ := TestCoreUnsealed(t)
			s := c.namespaceStore
			rootCtx := namespace.RootContext(context.Background())
			ns := testCreateStaticNamespace(t, c)

			s.lock.Lock()
			require.NoError(t, s.sealNamespaceLocked(rootCtx, ns))
			s.lock.Unlock()
			sealConfig := c.sealManager.autoSealConfig(ns.UUID)
			c.sealManager.RemoveNamespace(ns)
			c.sealManager.RegisterPendingAutoUnseal(ns, sealConfig)

			// A state change holds the state lock while the seal wrapper answers.
			ctx, cancel := context.WithCancel(rootCtx)
			defer cancel()
			remaining := make(chan int, 1)
			c.stateLock.Lock()
			go func() { remaining <- s.retryPendingAutoUnseal(ctx) }()
			built := assert.Eventually(t, func() bool {
				return c.sealManager.NamespaceSeal(ns.UUID) != nil
			}, 10*time.Second, 10*time.Millisecond)

			if tt.teardown {
				cancel()
				select {
				case got := <-remaining:
					assert.Equal(t, 1, got)
				case <-time.After(10 * time.Second):
					assert.Fail(t, "auto unseal must stop without the state lock")
				}
			}
			assert.True(t, c.NamespaceSealed(ns), "namespace must not be unsealed during a state change")
			c.stateLock.Unlock()
			require.True(t, built, "seal must be built without the state lock")

			if tt.teardown {
				require.Contains(t, c.sealManager.PendingAutoUnseal(), ns.UUID)
				return
			}
			require.Equal(t, 0, <-remaining)
			require.False(t, c.NamespaceSealed(ns))
		})
	}
}

// TestNamespaceStore_AutoUnsealNestedInBackground verifies that the background
// retry also unseals the auto seal children of the namespaces it unseals,
// without waiting for the next retry interval.
func TestNamespaceStore_AutoUnsealNestedInBackground(t *testing.T) {
	tests := []struct {
		name       string
		breakChild bool
	}{
		{name: "child is unsealed after its parent"},
		{name: "child with an unusable seal wrapper stays pending", breakChild: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _, _ := TestCoreUnsealed(t)
			s := c.namespaceStore
			rootCtx := namespace.RootContext(context.Background())
			parent := testCreateStaticNamespace(t, c)

			req := logical.TestRequest(t, logical.UpdateOperation, "namespaces/child")
			req.Data["seal"] = testStaticSealStanza("")
			_, err := c.systemBackend.HandleRequest(namespace.ContextWithNamespace(rootCtx, parent), req)
			require.NoError(t, err)
			child, err := s.GetNamespaceByPath(rootCtx, "foo/child/")
			require.NoError(t, err)
			require.NotNil(t, child)
			if tt.breakChild {
				testWriteNamespaceWrapperConfig(t, c, child, "test-key", "")
			}

			s.lock.Lock()
			require.NoError(t, s.sealNamespaceLocked(rootCtx, parent))
			s.lock.Unlock()
			require.True(t, c.NamespaceSealed(child))
			c.sealManager.RemoveNamespace(child)

			s.autoUnsealOnNode(parent)
			require.Eventually(t, func() bool {
				_, pending := c.sealManager.PendingAutoUnseal()[child.UUID]
				return !c.NamespaceSealed(parent) && pending == tt.breakChild &&
					c.NamespaceSealed(child) == tt.breakChild
			}, 10*time.Second, 10*time.Millisecond)
		})
	}
}
