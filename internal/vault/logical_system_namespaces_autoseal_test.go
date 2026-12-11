// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"fmt"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/stretchr/testify/require"
)

// testStaticSealStanza returns a seal stanza for the builtin static wrapper,
// which needs no external service, followed by the given extra settings.
func testStaticSealStanza(extra string) string {
	return fmt.Sprintf(`seal "static" {
    current_key_id = "test-key"
    current_key = "%064x"
%s
}`, 1, extra)
}

func TestNamespaceBackend_CreateAutoSeal(t *testing.T) {
	tests := []struct {
		name            string
		seal            string
		pgpKeys         []string
		recoveryPGPKeys []string
		wantErr         bool
		wantShares      int
		wantThreshold   int
	}{
		{
			name: "recovery key shares are generated",
			seal: testStaticSealStanza(`    recovery_shares = 3
    recovery_threshold = 2`),
			wantShares:    3,
			wantThreshold: 2,
		},
		{
			name: "recovery key generation is deferred",
			seal: testStaticSealStanza(`    recovery_shares = 0
    recovery_threshold = 0`),
		},
		{
			name:          "default recovery settings are used",
			seal:          testStaticSealStanza(""),
			wantShares:    defaultNamespaceRecoveryShares,
			wantThreshold: defaultNamespaceRecoveryThreshold,
		},
		{
			name: "shamir settings are rejected",
			seal: testStaticSealStanza(`    shares = 3
    threshold = 2`),
			wantErr: true,
		},
		{
			name:    "pgp_keys is rejected",
			seal:    testStaticSealStanza(""),
			pgpKeys: []string{"key1", "key2", "key3", "key4", "key5"},
			wantErr: true,
		},
		{
			name:            "recovery_pgp_keys must match recovery_shares",
			seal:            testStaticSealStanza(""),
			recoveryPGPKeys: []string{"key1"},
			wantErr:         true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, rootShares, _ := TestCoreUnsealed(t)
			b := c.systemBackend
			rootCtx := namespace.RootContext(context.Background())

			req := logical.TestRequest(t, logical.UpdateOperation, "namespaces/foo")
			req.Data["seal"] = tt.seal
			if tt.pgpKeys != nil {
				req.Data["pgp_keys"] = tt.pgpKeys
			}
			if tt.recoveryPGPKeys != nil {
				req.Data["recovery_pgp_keys"] = tt.recoveryPGPKeys
			}
			resp, err := b.HandleRequest(rootCtx, req)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)

			if tt.wantShares > 0 {
				require.Len(t, resp.Data["recovery_key_shares"], tt.wantShares)
				require.Equal(t, tt.wantThreshold, resp.Data["recovery_key_threshold"])
			} else {
				require.NotContains(t, resp.Data, "recovery_key_shares")
			}
			require.NotContains(t, resp.Data, "key_shares")

			ns, err := c.namespaceStore.GetNamespaceByPath(rootCtx, "foo/")
			require.NoError(t, err)
			require.NotNil(t, ns)
			require.False(t, c.NamespaceSealed(ns), "namespace should start unsealed")

			// Restart the core: the namespace must be unsealed again
			// automatically, with no key shares supplied.
			require.NoError(t, TestCoreSeal(c))
			for _, key := range rootShares {
				_, err := TestCoreUnseal(c, key)
				require.NoError(t, err)
			}

			ns, err = c.namespaceStore.GetNamespaceByPath(rootCtx, "foo/")
			require.NoError(t, err)
			require.NotNil(t, ns)
			require.False(t, c.NamespaceSealed(ns), "namespace should be unsealed after restart")
		})
	}
}

// TestNamespaceBackend_AutoSealManualSeal verifies the seal status of a
// namespace protected by an auto seal, and that it can only be sealed manually
// when recovery key shares exist to unseal it again.
func TestNamespaceBackend_AutoSealManualSeal(t *testing.T) {
	tests := []struct {
		name          string
		recovery      string
		wantThreshold int
		wantShares    int
		wantSealErr   bool
	}{
		{
			name: "namespace with recovery key shares can be sealed",
			recovery: `    recovery_shares = 3
    recovery_threshold = 2`,
			wantThreshold: 2,
			wantShares:    3,
		},
		{
			name: "namespace without recovery key shares cannot be sealed",
			recovery: `    recovery_shares = 0
    recovery_threshold = 0`,
			wantSealErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _, _ := TestCoreUnsealed(t)
			b := c.systemBackend
			rootCtx := namespace.RootContext(context.Background())

			req := logical.TestRequest(t, logical.UpdateOperation, "namespaces/foo")
			req.Data["seal"] = testStaticSealStanza(tt.recovery)
			_, err := b.HandleRequest(rootCtx, req)
			require.NoError(t, err)

			req = logical.TestRequest(t, logical.ReadOperation, "namespaces/foo/seal-status")
			resp, err := b.HandleRequest(rootCtx, req)
			require.NoError(t, err)
			require.Equal(t, tt.wantThreshold, resp.Data["t"])
			require.Equal(t, tt.wantShares, resp.Data["n"])

			req = logical.TestRequest(t, logical.UpdateOperation, "namespaces/foo/seal")
			_, err = b.HandleRequest(rootCtx, req)
			ns, nsErr := c.namespaceStore.GetNamespaceByPath(rootCtx, "foo/")
			require.NoError(t, nsErr)
			if tt.wantSealErr {
				require.Error(t, err)
				require.False(t, c.NamespaceSealed(ns))
				return
			}
			require.NoError(t, err)
			require.True(t, c.NamespaceSealed(ns))
		})
	}
}
