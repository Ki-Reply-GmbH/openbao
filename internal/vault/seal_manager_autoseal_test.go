// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
	"github.com/openbao/go-kms-wrapping/wrappers/static/v2"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	vaultseal "github.com/openbao/openbao/v2/internal/vault/seal"
	"github.com/stretchr/testify/require"
)

// testStaticAccess returns a seal access backed by the builtin static
// wrapper, using the given key id and a key derived from seed.
func testStaticAccess(t *testing.T, keyID string, seed int) vaultseal.Access {
	t.Helper()
	w := static.NewWrapper()
	_, err := w.SetConfig(context.Background(), wrapping.WithConfigMap(map[string]string{
		"current_key_id": keyID,
		"current_key":    fmt.Sprintf("%064x", seed),
	}))
	require.NoError(t, err)
	return vaultseal.NewAccess(w)
}

// corruptingAccess wraps a seal access and alters every decrypted value, to
// simulate a seal wrapper configuration that does not round-trip correctly.
type corruptingAccess struct {
	vaultseal.Access
}

func (c *corruptingAccess) Decrypt(ctx context.Context, blob *wrapping.BlobInfo, opts ...wrapping.Option) ([]byte, error) {
	pt, err := c.Access.Decrypt(ctx, blob, opts...)
	if err != nil {
		return nil, err
	}
	return append(pt, 0), nil
}

func TestVerifySealRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		access  func(t *testing.T) vaultseal.Access
		wantErr bool
	}{
		{
			name: "working seal passes",
			access: func(t *testing.T) vaultseal.Access {
				return testStaticAccess(t, "test-key", 1)
			},
		},
		{
			name: "seal returning a different value fails",
			access: func(t *testing.T) vaultseal.Access {
				return &corruptingAccess{Access: testStaticAccess(t, "test-key", 1)}
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewAutoSeal(tt.access(t))
			require.NoError(t, err)
			err = s.VerifyRoundTrip(context.Background())
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestVerifyNamespaceSealSwap(t *testing.T) {
	tests := []struct {
		name string
		seed int
		// recoveryKeySeed, if set, re-encrypts the recovery key with another
		// key, as an interrupted re-encryption could leave it.
		recoveryKeySeed int
		wantErr         bool
	}{
		{
			name: "same wrapper key passes",
			seed: 1,
		},
		{
			name:    "different wrapper key cannot decrypt stored keys",
			seed:    2,
			wantErr: true,
		},
		{
			name:            "recovery key encrypted with another key is rejected",
			seed:            1,
			recoveryKeySeed: 2,
			wantErr:         true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _, _ := TestCoreUnsealed(t)
			rootCtx := namespace.RootContext(context.Background())

			// The namespace is created with the static key derived from seed 1.
			req := logical.TestRequest(t, logical.UpdateOperation, "namespaces/foo")
			req.Data["seal"] = testStaticSealStanza(`    recovery_shares = 1
    recovery_threshold = 1`)
			_, err := c.systemBackend.HandleRequest(rootCtx, req)
			require.NoError(t, err)

			ns, err := c.namespaceStore.GetNamespaceByPath(rootCtx, "foo/")
			require.NoError(t, err)
			require.NotNil(t, ns)

			newTestSeal := func(seed int) *autoSeal {
				s, err := NewAutoSeal(testStaticAccess(t, "test-key", seed))
				require.NoError(t, err)
				s.SetCore(c)
				s.SetMetaPrefix(NamespaceStoragePathPrefix(ns))
				s.SetConfigAccess(c.barrier)
				return s
			}

			if tt.recoveryKeySeed != 0 {
				recoveryKey, err := newTestSeal(1).RecoveryKey(rootCtx)
				require.NoError(t, err)
				require.NoError(t, newTestSeal(tt.recoveryKeySeed).SetRecoveryKey(rootCtx, recoveryKey))
			}

			err = verifyNamespaceSealSwap(rootCtx, newTestSeal(tt.seed))
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestSealManager_RootKeySharingExcludesAutoSeal(t *testing.T) {
	c, _, _ := TestCoreUnsealed(t)
	rootCtx := namespace.RootContext(context.Background())

	autoNs := testCreateStaticNamespace(t, c)
	shamirNs := &namespace.Namespace{Path: "bar/"}
	TestCoreCreateUnsealedNamespaces(t, c, shamirNs)
	shamirNs, err := c.namespaceStore.GetNamespaceByPath(rootCtx, "bar/")
	require.NoError(t, err)

	tests := []struct {
		name     string
		uuid     string
		wantKeys bool
	}{
		{
			name:     "shamir namespace keys are shared",
			uuid:     shamirNs.UUID,
			wantKeys: true,
		},
		{
			name: "auto seal namespace keys are not shared",
			uuid: autoNs.UUID,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.wantKeys, slices.Contains(c.sealManager.NamespacesWithKeys(), tt.uuid))

			keys, err := c.NamespaceKeys(rootCtx, []string{tt.uuid})
			require.NoError(t, err)
			require.Equal(t, tt.wantKeys, len(keys) == 1)
		})
	}
}

func TestNamespaceStore_AutoUnsealOnNode(t *testing.T) {
	c, _, _ := TestCoreUnsealed(t)
	rootCtx := namespace.RootContext(context.Background())
	ns := testCreateStaticNamespace(t, c)

	// Seal the namespace on this node only, as a standby sees a namespace
	// created on the active node, without marking it manually sealed.
	c.namespaceStore.lock.Lock()
	require.NoError(t, c.namespaceStore.sealNamespaceLocked(rootCtx, ns))
	c.namespaceStore.lock.Unlock()
	require.True(t, c.NamespaceSealed(ns))

	tests := []struct {
		name string
	}{
		{name: "sealed namespace is unsealed with the seal wrapper of the node"},
		{name: "a second call on the unsealed namespace is a no-op"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c.namespaceStore.autoUnsealOnNode(ns)
			require.Eventually(t, func() bool {
				return !c.NamespaceSealed(ns) && len(c.sealManager.PendingAutoUnseal()) == 0
			}, 10*time.Second, 10*time.Millisecond)
		})
	}
}

// TestNamespaceStore_InvalidateUnavailableWrapper verifies that a node which
// cannot use the seal wrapper of a namespace created on another node keeps
// working, and unseals the namespace once the wrapper is available.
func TestNamespaceStore_InvalidateUnavailableWrapper(t *testing.T) {
	tests := []struct {
		name           string
		manuallySealed bool
	}{
		{name: "namespace is unsealed once the seal wrapper is available"},
		{name: "manually sealed namespace stays sealed", manuallySealed: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _, _ := TestCoreUnsealed(t)
			s := c.namespaceStore
			rootCtx := namespace.RootContext(context.Background())
			ns := testCreateStaticNamespace(t, c)

			// Forget the namespace seal, as on a node that never loaded it.
			if tt.manuallySealed {
				require.NoError(t, s.SealNamespace(rootCtx, "foo"))
			} else {
				s.lock.Lock()
				require.NoError(t, s.sealNamespaceLocked(rootCtx, ns))
				s.lock.Unlock()
			}
			c.sealManager.RemoveNamespace(ns)
			testWriteNamespaceWrapperConfig(t, c, ns, "test-key", "")

			child, _, err := s.Invalidate(rootCtx, namespace.RootNamespaceUUID, ns.UUID)
			require.NoError(t, err)
			require.True(t, c.NamespaceSealed(child))
			s.autoUnsealOnNode(child)
			require.True(t, c.NamespaceSealed(child))
			require.Equal(t, 1, s.retryPendingAutoUnseal(rootCtx))

			testWriteNamespaceWrapperConfig(t, c, ns, "test-key", fmt.Sprintf("%064x", 1))
			require.Equal(t, 0, s.retryPendingAutoUnseal(rootCtx))
			require.Equal(t, tt.manuallySealed, c.NamespaceSealed(child))
		})
	}
}
