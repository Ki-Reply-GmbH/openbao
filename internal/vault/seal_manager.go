// Copyright (c) 2025 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/armon/go-radix"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-multierror"
	"github.com/hashicorp/go-uuid"
	wrapping "github.com/openbao/go-kms-wrapping/v2"
	"github.com/openbao/openbao/sdk/v2/helper/locksutil"
	"github.com/openbao/openbao/sdk/v2/helper/shamir"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/openbao/openbao/v2/internal/vault/barrier"
	vaultseal "github.com/openbao/openbao/v2/internal/vault/seal"
)

// namespaceSealKMSConfigPath holds the auto seal configuration of a namespace.
// Like the seal configuration, it is stored under the parent barrier, scoped
// to the namespace storage prefix.
const namespaceSealKMSConfigPath = "core/seal-kms-config"

var ErrNotSealable = errors.New("namespace is not sealable")

// pendingAutoUnseal is a namespace protected by an auto seal that could not be
// unsealed when it was loaded, typically because its KMS was unreachable.
type pendingAutoUnseal struct {
	ns         *namespace.Namespace
	sealConfig SealConfig
}

// namespaceKMSConfig is the persisted auto seal configuration of a namespace,
// that is the wrapper type and the configuration passed to it.
type namespaceKMSConfig struct {
	Type   string            `json:"type"`
	Config map[string]string `json:"config"`
}

// ErrInvalidKey is returned if there is a user-based error with a provided
// unseal key. This will be shown to the user, so should not contain
// information that is sensitive.
type ErrInvalidKey struct {
	Reason string
}

func (e *ErrInvalidKey) Error() string {
	return fmt.Sprintf("invalid key: %v", e.Reason)
}

// These variables hold the unseal key parts to reconstruct the key and
// operation nonce.
type unlockInformation struct {
	Parts shamir.Shares
	Nonce string
}

// SealManager couples namespaces to storage barriers and their seals, managing
// barrier/seal/rotation/config state for all namespaces, including root.
type SealManager struct {
	core *Core

	lock sync.RWMutex
	// invalidated atomic.Bool

	sealByNamespace              map[string]Seal
	unlockInformationByNamespace map[string]*unlockInformation
	rotationConfigByNamespace    map[string]*rotationConfig
	barrierByNamespacePath       *radix.Tree

	// storedKeysLocks serialize, per namespace, the operations replacing its
	// stored keys. They are held during KMS calls and, unlike lock, are not needed
	// to serve requests. If both are needed, they must be acquired before lock.
	storedKeysLocks []*locksutil.LockEntry

	// wrapperMetadataByNamespace holds the non-sensitive metadata reported by
	// the wrapper of each namespace protected by an auto seal.
	wrapperMetadataByNamespace map[string]map[string]string

	// pendingAutoUnsealByNamespace holds the namespaces protected by an auto
	// seal that could not be unsealed when loaded, waiting to be retried.
	pendingAutoUnsealByNamespace map[string]*pendingAutoUnseal

	// logger is the server logger copied over from core
	logger hclog.Logger
}

// NewSealManager creates a new seal manager with core reference and logger.
func NewSealManager(core *Core, logger hclog.Logger) *SealManager {
	return &SealManager{
		core: core,
		barrierByNamespacePath: radix.NewFromMap(map[string]any{
			"": core.barrier,
		}),
		sealByNamespace: map[string]Seal{
			namespace.RootNamespaceUUID: core.seal,
		},
		unlockInformationByNamespace: make(map[string]*unlockInformation),
		rotationConfigByNamespace:    make(map[string]*rotationConfig),
		wrapperMetadataByNamespace:   make(map[string]map[string]string),
		storedKeysLocks:              locksutil.CreateLocks(),
		pendingAutoUnsealByNamespace: make(map[string]*pendingAutoUnseal),
		logger:                       logger,
	}
}

// SetupSealManager is called on core creation to initialize the seal manager.
func (c *Core) SetupSealManager() {
	sealLogger := c.WithBaseLogger("seals")
	c.sealManager = NewSealManager(c, sealLogger)
	c.sealManager.Reset()
}

// sealAll seals barriers of all namespaces and resets seal manager state.
func (sm *SealManager) sealAll() error {
	var errs error
	sm.barrierByNamespacePath.Walk(func(path string, b any) bool {
		if b != nil {
			errs = errors.Join(errs, b.(barrier.SecurityBarrier).Seal())
		}
		return false
	})

	sm.Reset()
	return errs
}

// Reset clears rotation and unlock internal states.
func (sm *SealManager) Reset() {
	sm.unlockInformationByNamespace = map[string]*unlockInformation{}
	sm.rotationConfigByNamespace = map[string]*rotationConfig{}
}

// SetSeal creates a seal with provided config and sets it as provided namespace seal;
// Initializes seal, creating security barrier and persisting seal config.
func (sm *SealManager) SetSeal(ctx context.Context, sealConfig *SealConfig, ns *namespace.Namespace, writeToStorage bool) error {
	// Check if we have the seal present; if so, don't set any seal
	// information as we don't want to overwrite what we have.
	sm.lock.RLock()
	_, present := sm.sealByNamespace[ns.UUID]
	sm.lock.RUnlock()
	if present {
		return nil
	}

	if err := sealConfig.Validate(); err != nil {
		return fmt.Errorf("invalid seal configuration: %w", err)
	}

	metaPrefix := NamespaceStoragePathPrefix(ns)

	// The configuration access should always at least use the parent's seal
	// configuration information.
	parent, ok := ns.ParentPath()
	if !ok {
		return fmt.Errorf("cannot seal the root namespace via this approach")
	}
	parentBarrier := sm.NamespaceBarrierByLongestPrefix(parent)
	configAccess := &secureStorageAccess{barrier: parentBarrier}

	ctx = namespace.ContextWithNamespace(ctx, ns)

	// The seal type depends on the provided configuration: Shamir seals need
	// no further information, while auto seals are built from the KMS
	// configuration supplied at creation or read back from storage.
	var nsSeal Seal
	var kmsConfig *namespaceKMSConfig
	var metadata map[string]string
	if sealConfig.Type == vaultseal.WrapperTypeShamir.String() {
		nsSeal = NewDefaultSeal(vaultseal.NewAccess(vaultseal.NewShamirWrapper()))
	} else {
		var err error
		kmsConfig, err = sm.namespaceKMSConfig(ctx, configAccess, metaPrefix, sealConfig, writeToStorage)
		if err != nil {
			return err
		}
		nsSeal, metadata, err = sm.newNamespaceAutoSeal(ctx, kmsConfig)
		if err != nil {
			return err
		}
	}

	nsSeal.SetCore(sm.core)
	nsSeal.SetMetaPrefix(metaPrefix)
	nsSeal.SetConfigAccess(parentBarrier)

	if err := nsSeal.Init(ctx); err != nil {
		if kmsConfig != nil {
			_ = nsSeal.Finalize(ctx)
		}
		return fmt.Errorf("error initializing seal: %w", err)
	}

	// A new auto seal configuration must work for both encryption and
	// decryption before the namespace is created on top of it.
	if writeToStorage && kmsConfig != nil {
		if err := verifySealRoundTrip(ctx, nsSeal.GetAccess()); err != nil {
			_ = nsSeal.Finalize(ctx)
			return fmt.Errorf("auto seal verification failed: %w", err)
		}
	}

	// All KMS calls above run without the lock, so that a slow KMS, or a
	// transit seal served by this same server, cannot block other requests.
	sm.lock.Lock()
	defer sm.lock.Unlock()

	if _, ok := sm.sealByNamespace[ns.UUID]; ok {
		if kmsConfig != nil {
			_ = nsSeal.Finalize(ctx)
		}
		return nil
	}

	nsBarrier := barrier.NewAESGCMBarrier(sm.core.physical, ns)
	sm.barrierByNamespacePath.Insert(ns.Path, nsBarrier)
	sm.sealByNamespace[ns.UUID] = nsSeal
	if metadata != nil {
		sm.wrapperMetadataByNamespace[ns.UUID] = metadata
	}

	if writeToStorage {
		if kmsConfig != nil {
			buf, err := json.Marshal(kmsConfig)
			if err != nil {
				return fmt.Errorf("failed to encode auto seal configuration: %w", err)
			}
			if err := configAccess.Put(ctx, metaPrefix+namespaceSealKMSConfigPath, buf); err != nil {
				return fmt.Errorf("failed to write auto seal configuration: %w", err)
			}
		}

		if err := nsSeal.SetBarrierConfig(ctx, sealConfig); err != nil {
			return fmt.Errorf("failed to set barrier config: %w", err)
		}
	}

	return nil
}

// namespaceKMSConfig returns the auto seal configuration of a namespace. At
// creation it is taken from the provided seal configuration; otherwise it is
// read back from storage under the parent barrier.
func (sm *SealManager) namespaceKMSConfig(ctx context.Context, configAccess StorageAccess, metaPrefix string, sealConfig *SealConfig, fromRequest bool) (*namespaceKMSConfig, error) {
	if fromRequest {
		if sealConfig.kmsConfig == nil {
			return nil, errors.New("missing auto seal configuration")
		}
		return sealConfig.kmsConfig, nil
	}

	buf, err := configAccess.Get(ctx, metaPrefix+namespaceSealKMSConfigPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read auto seal configuration: %w", err)
	}
	if buf == nil {
		return nil, errors.New("auto seal configuration not found")
	}

	var kmsConfig namespaceKMSConfig
	if err := json.Unmarshal(buf, &kmsConfig); err != nil {
		return nil, fmt.Errorf("failed to decode auto seal configuration: %w", err)
	}
	if kmsConfig.Type != sealConfig.Type {
		return nil, fmt.Errorf("auto seal type %q does not match seal type %q", kmsConfig.Type, sealConfig.Type)
	}

	return &kmsConfig, nil
}

// sealTestValueSize is the size of the random value used to verify that an
// auto seal works for both encryption and decryption.
const sealTestValueSize = 32

// verifySealRoundTrip encrypts a random test value with the given seal access
// and decrypts it again, checking the result. This proves that the KMS
// configuration works in both directions, which matters for public key KMSes.
func verifySealRoundTrip(ctx context.Context, access vaultseal.Access) error {
	testValue, err := uuid.GenerateRandomBytes(sealTestValueSize)
	if err != nil {
		return fmt.Errorf("failed to generate seal test value: %w", err)
	}

	blob, err := access.Encrypt(ctx, testValue)
	if err != nil {
		return fmt.Errorf("failed to encrypt seal test value: %w", err)
	}

	plaintext, err := access.Decrypt(ctx, blob)
	if err != nil {
		return fmt.Errorf("failed to decrypt seal test value: %w", err)
	}

	if !bytes.Equal(testValue, plaintext) {
		return errors.New("seal test value did not decrypt to the expected value")
	}

	return nil
}

// verifyNamespaceSealSwap is the test-before-swap guard for a new namespace
// seal configuration: the new seal must decrypt the stored barrier key and
// then pass an encryption and decryption round-trip.
func verifyNamespaceSealSwap(ctx context.Context, newSeal Seal) error {
	storedKeys, err := newSeal.GetStoredKeys(ctx)
	if err != nil {
		return fmt.Errorf("new seal cannot decrypt stored keys: %w", err)
	}
	if len(storedKeys) != 1 {
		return fmt.Errorf("expected exactly one stored key, got %d", len(storedKeys))
	}

	return verifySealRoundTrip(ctx, newSeal.GetAccess())
}

// newNamespaceAutoSeal builds an auto seal for a namespace through the KMS
// plugin catalog. Wrappers never read environment variables in this context,
// so that a namespace cannot pick up configuration belonging to the server.
func (sm *SealManager) newNamespaceAutoSeal(ctx context.Context, kmsConfig *namespaceKMSConfig) (Seal, map[string]string, error) {
	if sm.core.kmsPluginCatalog == nil {
		return nil, nil, errors.New("no KMS plugin catalog available")
	}

	wrapper, wrapperConfig, err := sm.core.kmsPluginCatalog.ConfigureWrapper(ctx, kmsConfig.Type,
		wrapping.WithConfigMap(kmsConfig.Config), wrapping.WithDisallowEnvVars(true))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to configure %q wrapper: %w", kmsConfig.Type, err)
	}

	nsSeal, err := NewAutoSeal(vaultseal.NewAccess(wrapper))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create auto seal: %w", err)
	}

	return nsSeal, wrapperConfig.Metadata, nil
}

// initNamespaceAutoSeal builds and initializes an auto seal for an existing
// namespace from the given KMS configuration. It also returns the parent
// barrier access, under which the configuration of the namespace is stored.
func (sm *SealManager) initNamespaceAutoSeal(ctx context.Context, ns *namespace.Namespace, kmsConfig *namespaceKMSConfig) (Seal, map[string]string, StorageAccess, error) {
	parent, ok := ns.ParentPath()
	if !ok {
		return nil, nil, nil, errors.New("cannot change the seal of the root namespace via this approach")
	}
	parentBarrier := sm.NamespaceBarrierByLongestPrefix(parent)

	nsSeal, metadata, err := sm.newNamespaceAutoSeal(ctx, kmsConfig)
	if err != nil {
		return nil, nil, nil, err
	}

	nsSeal.SetCore(sm.core)
	nsSeal.SetMetaPrefix(NamespaceStoragePathPrefix(ns))
	nsSeal.SetConfigAccess(parentBarrier)

	if err := nsSeal.Init(ctx); err != nil {
		_ = nsSeal.Finalize(ctx)
		return nil, nil, nil, fmt.Errorf("error initializing seal: %w", err)
	}

	return nsSeal, metadata, &secureStorageAccess{barrier: parentBarrier}, nil
}

// lockStoredKeys acquires the stored keys lock of a namespace and returns the
// function releasing it.
func (sm *SealManager) lockStoredKeys(nsUUID string) func() {
	lock := locksutil.LockForKey(sm.storedKeysLocks, nsUUID)
	lock.Lock()
	return lock.Unlock
}

// UpdateNamespaceSeal replaces the auto seal configuration of a namespace.
// The new configuration must pass the test-before-swap guard before it is
// stored; the stored keys are then re-encrypted if the KMS key changed.
func (sm *SealManager) UpdateNamespaceSeal(ctx context.Context, ns *namespace.Namespace, kmsConfig *namespaceKMSConfig) error {
	defer sm.lockStoredKeys(ns.UUID)()

	// A namespace waiting for an auto unseal retry may have no seal yet, for
	// example when its wrapper could not be configured; updating its
	// configuration is how an operator fixes that.
	current := sm.NamespaceSeal(ns.UUID)
	var currentType string
	if current != nil {
		if current.BarrierType() == vaultseal.WrapperTypeShamir {
			return errors.New("the seal configuration of a shamir sealed namespace cannot be updated")
		}
		currentType = current.BarrierType().String()
	} else {
		sm.lock.RLock()
		pending, ok := sm.pendingAutoUnsealByNamespace[ns.UUID]
		sm.lock.RUnlock()
		if !ok {
			return ErrNotSealable
		}
		currentType = pending.sealConfig.Type
	}
	if currentType != kmsConfig.Type {
		return fmt.Errorf("changing the seal type from %q to %q is not supported", currentType, kmsConfig.Type)
	}

	ctx = namespace.ContextWithNamespace(ctx, ns)
	newSeal, metadata, configAccess, err := sm.initNamespaceAutoSeal(ctx, ns, kmsConfig)
	if err != nil {
		return err
	}

	if err := verifyNamespaceSealSwap(ctx, newSeal); err != nil {
		_ = newSeal.Finalize(ctx)
		return fmt.Errorf("new seal configuration rejected: %w", err)
	}

	buf, err := json.Marshal(kmsConfig)
	if err != nil {
		_ = newSeal.Finalize(ctx)
		return fmt.Errorf("failed to encode auto seal configuration: %w", err)
	}

	// The KMS calls above run without the lock; under the lock, make sure no
	// other update replaced the seal in the meantime before storing ours.
	sm.lock.Lock()
	if sm.sealByNamespace[ns.UUID] != current {
		sm.lock.Unlock()
		_ = newSeal.Finalize(ctx)
		return errors.New("the seal configuration was changed concurrently, retry the update")
	}
	if err := configAccess.Put(ctx, NamespaceStoragePathPrefix(ns)+namespaceSealKMSConfigPath, buf); err != nil {
		sm.lock.Unlock()
		_ = newSeal.Finalize(ctx)
		return fmt.Errorf("failed to write auto seal configuration: %w", err)
	}
	sm.swapNamespaceSeal(ns, newSeal, metadata)
	sm.lock.Unlock()

	if current != nil {
		sm.finalizeNamespaceSeal(ctx, ns, current)
	}
	sm.upgradeNamespaceKeys(ctx, ns, newSeal)

	return nil
}

// ReloadNamespaceSeal rebuilds the auto seal of a namespace from the
// configuration in storage. It is used on standby nodes after the
// configuration was updated on the active node.
func (sm *SealManager) ReloadNamespaceSeal(ctx context.Context, ns *namespace.Namespace) error {
	current := sm.NamespaceSeal(ns.UUID)
	if current == nil || current.BarrierType() == vaultseal.WrapperTypeShamir {
		return nil
	}

	parent, ok := ns.ParentPath()
	if !ok {
		return errors.New("cannot reload the seal of the root namespace via this approach")
	}
	configAccess := &secureStorageAccess{barrier: sm.NamespaceBarrierByLongestPrefix(parent)}

	ctx = namespace.ContextWithNamespace(ctx, ns)
	kmsConfig, err := sm.namespaceKMSConfig(ctx, configAccess, NamespaceStoragePathPrefix(ns),
		&SealConfig{Type: current.BarrierType().String()}, false)
	if err != nil {
		return err
	}

	newSeal, metadata, _, err := sm.initNamespaceAutoSeal(ctx, ns, kmsConfig)
	if err != nil {
		return err
	}

	sm.lock.Lock()
	if sm.sealByNamespace[ns.UUID] != current {
		// Another reload or update already replaced the seal.
		sm.lock.Unlock()
		_ = newSeal.Finalize(ctx)
		return nil
	}
	sm.swapNamespaceSeal(ns, newSeal, metadata)
	sm.lock.Unlock()

	sm.finalizeNamespaceSeal(ctx, ns, current)
	sm.logger.Info("reloaded namespace seal configuration", "namespace", ns.Path)

	return nil
}

// swapNamespaceSeal replaces the seal of a namespace in memory. The caller
// must hold the write lock, and finalize the previous seal once released.
func (sm *SealManager) swapNamespaceSeal(ns *namespace.Namespace, newSeal Seal, metadata map[string]string) {
	sm.sealByNamespace[ns.UUID] = newSeal
	sm.wrapperMetadataByNamespace[ns.UUID] = metadata
}

// finalizeNamespaceSeal releases the resources of a namespace seal that is
// no longer in use, such as an external plugin client.
func (sm *SealManager) finalizeNamespaceSeal(ctx context.Context, ns *namespace.Namespace, s Seal) {
	if err := s.Finalize(ctx); err != nil {
		sm.logger.Warn("failed to finalize previous namespace seal", "namespace", ns.Path, "error", err)
	}
}

// UpgradeNamespaceKeys re-encrypts, for every unsealed namespace protected by
// an auto seal, the stored keys whose KMS key differs from the current one,
// as is done for the root namespace after unseal.
func (sm *SealManager) UpgradeNamespaceKeys(ctx context.Context) {
	var namespaces []*namespace.Namespace
	sm.lock.RLock()
	sm.barrierByNamespacePath.Walk(func(_ string, b any) bool {
		if b == nil {
			return false
		}

		nsBarrier := b.(barrier.SecurityBarrier)
		ns := nsBarrier.Namespace()
		if ns.UUID == namespace.RootNamespaceUUID || nsBarrier.Sealed() {
			return false
		}

		if s := sm.sealByNamespace[ns.UUID]; s != nil && s.BarrierType() != vaultseal.WrapperTypeShamir {
			namespaces = append(namespaces, ns)
		}
		return false
	})
	sm.lock.RUnlock()

	for _, ns := range namespaces {
		if ctx.Err() != nil {
			return
		}
		sm.refreshAndUpgradeNamespaceKeys(ctx, ns)
	}
}

// refreshAndUpgradeNamespaceKeys re-encrypts the stored keys of a namespace using
// its stored configuration. The seal in memory may predate an update made by
// another node, and would re-encrypt the keys with the previous KMS key.
func (sm *SealManager) refreshAndUpgradeNamespaceKeys(ctx context.Context, ns *namespace.Namespace) {
	defer sm.lockStoredKeys(ns.UUID)()

	if err := sm.ReloadNamespaceSeal(ctx, ns); err != nil {
		sm.logger.Warn("failed to reload namespace seal, not re-encrypting its keys", "namespace", ns.Path, "error", err)
		return
	}
	sm.upgradeNamespaceKeys(ctx, ns, sm.NamespaceSeal(ns.UUID))
}

// upgradeNamespaceKeys re-encrypts the stored keys of a namespace with the
// current KMS key if needed. A failure is only logged: the keys remain
// readable and re-encryption is attempted again after the next unseal. The
// caller must hold the stored keys lock of the namespace.
func (sm *SealManager) upgradeNamespaceKeys(ctx context.Context, ns *namespace.Namespace, s Seal) {
	as, ok := s.(*autoSeal)
	if !ok {
		return
	}

	if err := as.UpgradeKeys(ctx); err != nil {
		sm.logger.Warn("failed to re-encrypt namespace seal keys, will retry after next unseal", "namespace", ns.Path, "error", err)
	}
}

// NamespaceSealMetadata returns the seal type of a namespace and, for auto
// seals, the non-sensitive metadata reported by its wrapper.
func (sm *SealManager) NamespaceSealMetadata(ns *namespace.Namespace) (string, map[string]string, error) {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	s := sm.sealByNamespace[ns.UUID]
	if s == nil {
		return "", nil, ErrNotSealable
	}

	metadata := make(map[string]string, len(sm.wrapperMetadataByNamespace[ns.UUID]))
	for k, v := range sm.wrapperMetadataByNamespace[ns.UUID] {
		metadata[k] = v
	}

	return s.BarrierType().String(), metadata, nil
}

// RemoveNamespace removes the given namespace from the SealManager's internal state.
func (sm *SealManager) RemoveNamespace(ns *namespace.Namespace) {
	sm.lock.Lock()
	defer sm.lock.Unlock()

	_, hasSeal := sm.sealByNamespace[ns.UUID]
	_, pending := sm.pendingAutoUnsealByNamespace[ns.UUID]
	if !hasSeal && !pending {
		return
	}

	delete(sm.sealByNamespace, ns.UUID)
	delete(sm.unlockInformationByNamespace, ns.UUID)
	delete(sm.rotationConfigByNamespace, ns.UUID)
	delete(sm.wrapperMetadataByNamespace, ns.UUID)
	delete(sm.pendingAutoUnsealByNamespace, ns.UUID)
	sm.barrierByNamespacePath.Delete(ns.Path)
}

// RegisterPendingAutoUnseal records a namespace protected by an auto seal that
// could not be unsealed when loaded. A sealed barrier is registered for it if
// none exists yet, so that the namespace and its children are reported sealed.
func (sm *SealManager) RegisterPendingAutoUnseal(ns *namespace.Namespace, sealConfig *SealConfig) {
	sm.lock.Lock()
	defer sm.lock.Unlock()

	if sm.namespaceBarrier(ns.Path) == nil {
		sm.barrierByNamespacePath.Insert(ns.Path, barrier.NewAESGCMBarrier(sm.core.physical, ns))
	}
	sm.pendingAutoUnsealByNamespace[ns.UUID] = &pendingAutoUnseal{
		ns:         ns,
		sealConfig: *sealConfig,
	}
}

// PendingAutoUnseal returns the namespaces waiting for an auto unseal retry.
func (sm *SealManager) PendingAutoUnseal() []*pendingAutoUnseal {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	pending := make([]*pendingAutoUnseal, 0, len(sm.pendingAutoUnsealByNamespace))
	for _, p := range sm.pendingAutoUnsealByNamespace {
		pending = append(pending, p)
	}
	return pending
}

// ClearPendingAutoUnseal removes a namespace from the auto unseal retry list.
func (sm *SealManager) ClearPendingAutoUnseal(nsUUID string) {
	sm.lock.Lock()
	defer sm.lock.Unlock()

	delete(sm.pendingAutoUnsealByNamespace, nsUUID)
}

// NamespaceView returns the BarrierView that applies to the given namespace.
// Remember that this method does not take in an existing storage type and is
// likely wrong to call within the context of a transaction.
func (c *Core) NamespaceView(ns *namespace.Namespace) barrier.View {
	b := c.sealManager.NamespaceBarrierByLongestPrefix(ns.Path)
	return NamespaceScopedView(b, ns)
}

// NamespaceBarrierByLongestPrefix acquires a read lock, and returns the barrier
// of a namespace matching the longest prefix of the provided path, going up to
// the root namespace.
func (sm *SealManager) NamespaceBarrierByLongestPrefix(nsPath string) barrier.SecurityBarrier {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	return sm.namespaceBarrierByLongestPrefix(nsPath)
}

// namespaceBarrierByLongestPrefix returns the barrier of a namespace matching
// the longest prefix of the provided path, going up to the root namespace.
func (sm *SealManager) namespaceBarrierByLongestPrefix(nsPath string) barrier.SecurityBarrier {
	_, v, exists := sm.barrierByNamespacePath.LongestPrefix(nsPath)
	if !exists {
		return nil
	}
	return v.(barrier.SecurityBarrier)
}

// NamespaceBarrier acquires a read lock and returns a barrier
// of a namespace with provided path.
func (sm *SealManager) NamespaceBarrier(nsPath string) barrier.SecurityBarrier {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	return sm.namespaceBarrier(nsPath)
}

// namespaceBarrier returns a namespace's barrier by namespace path.
func (sm *SealManager) namespaceBarrier(nsPath string) barrier.SecurityBarrier {
	v, exists := sm.barrierByNamespacePath.Get(nsPath)
	if !exists {
		return nil
	}

	return v.(barrier.SecurityBarrier)
}

// NamespaceSeal returns a namespace's seal by namespace UUID.
func (sm *SealManager) NamespaceSeal(nsUUID string) Seal {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	return sm.sealByNamespace[nsUUID]
}

// ResetUnsealProcess removes the current unlock parts from memory,
// to reset the unsealing process of a specified namespace.
func (sm *SealManager) ResetUnsealProcess(nsUUID string) {
	sm.lock.Lock()
	defer sm.lock.Unlock()

	delete(sm.unlockInformationByNamespace, nsUUID)
}

// NamespaceUnlockInformation returns the unlock information
// of a namespace with the given UUID.
func (sm *SealManager) NamespaceUnlockInformation(nsUUID string) *unlockInformation {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	return sm.unlockInformationByNamespace[nsUUID]
}

// SealStatus returns the seal status of a namespace, including its unlock
// progress.
func (sm *SealManager) SealStatus(ctx context.Context, ns *namespace.Namespace) (*SealStatusResponse, error) {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	// Verify that seal exists for a namespace. A namespace waiting for an
	// auto unseal retry may have no seal yet, but is reported as sealed.
	seal := sm.sealByNamespace[ns.UUID]
	if seal == nil {
		if pending, ok := sm.pendingAutoUnsealByNamespace[ns.UUID]; ok {
			return &SealStatusResponse{
				Type:        pending.sealConfig.Type,
				Initialized: true,
				Sealed:      true,
				T:           pending.sealConfig.SecretThreshold,
				N:           pending.sealConfig.SecretShares,
			}, nil
		}
		return nil, ErrNotSealable
	}

	// Check barrier
	b := sm.namespaceBarrier(ns.Path)
	if b == nil {
		return nil, ErrNotSealable
	}

	init, err := b.Initialized(ctx)
	if err != nil {
		sm.logger.Error("namespace barrier init check failed", "namespace", ns.Path, "error", err)
		return nil, err
	}
	if !init {
		sm.logger.Info("namespace security barrier not initialized", "namespace", ns.Path)
		return nil, barrier.ErrBarrierNotInit
	}

	// Verify seal configuration
	sealConfig, err := seal.BarrierConfig(ctx)
	if err != nil {
		return nil, err
	}
	if sealConfig == nil {
		return nil, errors.New("namespace barrier reports initialized but no seal configuration found")
	}

	var progress int
	var nonce string
	info := sm.unlockInformationByNamespace[ns.UUID]
	if info != nil {
		progress, nonce = len(info.Parts), info.Nonce
	}

	return &SealStatusResponse{
		Type:             sealConfig.Type,
		Initialized:      init,
		Sealed:           b.Sealed(),
		T:                sealConfig.SecretThreshold,
		N:                sealConfig.SecretShares,
		Progress:         progress,
		Nonce:            nonce,
		RecoverySeal:     seal.RecoveryKeySupported(),
		RecoverySealType: seal.RecoveryType(),
	}, nil
}

// UnsealNamespace unseals the barrier of the given namespace
// using provided key shares.
func (sm *SealManager) UnsealNamespace(ctx context.Context, ns *namespace.Namespace, key []byte) (bool, error) {
	sm.lock.Lock()
	defer sm.lock.Unlock()

	sm.logger.Debug("namespace unseal key supplied")

	barrier := sm.namespaceBarrier(ns.Path)
	if barrier == nil {
		return false, ErrNotSealable
	}

	// Check if already unsealed
	if !barrier.Sealed() {
		return true, nil
	}

	seal := sm.sealByNamespace[ns.UUID]
	if seal == nil {
		return false, ErrNotSealable
	}

	combinedKey, err := sm.unsealFragment(ctx, ns, seal, barrier, key)
	if err != nil || combinedKey == nil {
		return false, err
	}

	rootKey, err := sm.unsealKeyToRootKey(ctx, seal, combinedKey, false, true)
	if err != nil {
		return false, err
	}

	// Attempt to unseal
	if err := barrier.Unseal(ctx, rootKey); err != nil {
		return false, err
	}

	sm.logger.Info("unsealed namespace", "namespace", ns.Path)

	return true, nil
}

// unsealFragment verifies and records one part of the unseal shares,
// and attempts to unseal the namespace.
func (sm *SealManager) unsealFragment(ctx context.Context, ns *namespace.Namespace, seal Seal, b barrier.SecurityBarrier, key []byte) ([]byte, error) {
	// Verify the key length
	min, max := b.KeyLength()
	max += shamir.ShareOverhead
	if len(key) < min {
		return nil, &ErrInvalidKey{fmt.Sprintf("key is shorter than minimum %d bytes", min)}
	}
	if len(key) > max {
		return nil, &ErrInvalidKey{fmt.Sprintf("key is longer than maximum %d bytes", max)}
	}

	newKey, err := sm.recordUnsealPart(ns, key)
	if !newKey || err != nil {
		return nil, err
	}

	// getUnsealKey returns either a recovery key
	// (in the case of an autoseal) or an unseal key (shamir).
	return sm.getUnsealKey(ctx, seal, ns)
}

// recordUnsealPart takes in a key fragment, and returns true if it's a new fragment.
func (sm *SealManager) recordUnsealPart(ns *namespace.Namespace, key []byte) (bool, error) {
	info := sm.unlockInformationByNamespace[ns.UUID]
	if info != nil {
		if info.Parts.Has(key) {
			return false, nil
		}
	} else {
		uuid, err := uuid.GenerateUUID()
		if err != nil {
			return false, err
		}
		info = &unlockInformation{Nonce: uuid}
		sm.unlockInformationByNamespace[ns.UUID] = info
	}

	// Store this key
	info.Parts = append(info.Parts, key)
	return true, nil
}

// getUnsealKey uses key fragments recorded by recordUnsealPart and
// returns the combined key if the key share threshold is met.
// If the key fragments are part of a recovery key, also verify that
// it matches the stored recovery key on disk.
func (sm *SealManager) getUnsealKey(ctx context.Context, seal Seal, ns *namespace.Namespace) ([]byte, error) {
	var sealConfig *SealConfig
	var err error

	raftInfo := sm.core.raftInfo.Load()

	switch {
	case seal.RecoveryKeySupported():
		sealConfig, err = seal.RecoveryConfig(ctx)
	case sm.core.isRaftUnseal():
		// Ignore follower's seal config and refer to leader's barrier
		// configuration.
		sealConfig = raftInfo.leaderBarrierConfig
	default:
		sealConfig, err = seal.BarrierConfig(ctx)
	}

	if err != nil {
		return nil, err
	}
	if sealConfig == nil {
		return nil, errors.New("namespace barrier reports initialized but no seal configuration found")
	}

	info := sm.unlockInformationByNamespace[ns.UUID]
	if info == nil {
		return nil, errors.New("no unlock information found for namespace")
	}

	// Check if we don't have enough keys to unlock, proceed through the rest of
	// the call only if we have met the threshold
	if len(info.Parts) < sealConfig.SecretThreshold {
		sm.logger.Debug("cannot unseal namespace, not enough keys", "keys", len(info.Parts),
			"threshold", sealConfig.SecretThreshold, "nonce", info.Nonce)
		return nil, nil
	}

	defer func() {
		delete(sm.unlockInformationByNamespace, ns.UUID)
	}()

	// Recover the split key. recoveredKey is the shamir combined
	// key, or the single provided key if the threshold is 1.
	var unsealKey []byte
	if sealConfig.SecretThreshold == 1 {
		unsealKey = make([]byte, len(info.Parts[0]))
		copy(unsealKey, info.Parts[0])
	} else {
		unsealKey, err = shamir.Combine(info.Parts)
		if err != nil {
			return nil, &ErrInvalidKey{fmt.Sprintf("failed to compute combined key: %v", err)}
		}
	}

	if seal.RecoveryKeySupported() {
		if err := seal.VerifyRecoveryKey(ctx, unsealKey); err != nil {
			return nil, &ErrInvalidKey{fmt.Sprintf("failed to verify recovery key: %v", err)}
		}
	}

	return unsealKey, nil
}

// unsealKeyToRootKey takes a key provided by the user, either a recovery key
// if using an autoseal or an unseal key with Shamir. It returns a nil error
// if the key is valid and an error otherwise. It also returns the root key
// that can be used to unseal the barrier.
// If useTestSeal is true, seal will not be modified; this is used when not
// invoked as part of an unseal process. Otherwise in the non-legacy shamir
// case the combinedKey will be set in the seal, which means subsequent attempts
// to use the seal to read the root key will succeed, assuming combinedKey is
// valid.
// If allowMissing is true, a failure to find the root key in storage results
// in a nil error and a nil root key being returned.
func (sm *SealManager) unsealKeyToRootKey(ctx context.Context, seal Seal, combinedKey []byte, useTestSeal bool, allowMissing bool) ([]byte, error) {
	switch seal.BarrierType() {
	case vaultseal.WrapperTypeShamir:
		if useTestSeal {
			ns, err := namespace.FromContext(ctx)
			if err != nil {
				return nil, err
			}

			testseal := NewDefaultSeal(vaultseal.NewAccess(vaultseal.NewShamirWrapper()))
			testseal.SetCore(sm.core)
			testseal.SetMetaPrefix(NamespaceStoragePathPrefix(ns))
			cfg, err := seal.BarrierConfig(ctx)
			if err != nil {
				return nil, fmt.Errorf("failed to setup test barrier config: %w", err)
			}
			if cfg == nil {
				return nil, errors.New("namespace barrier reports initialized but no seal configuration found")
			}
			testseal.SetCachedBarrierConfig(cfg)
			seal = testseal
		}

		shamirWrapper, err := seal.GetShamirWrapper()
		if err != nil {
			return nil, err
		}

		if err = shamirWrapper.SetAesGcmKeyBytes(combinedKey); err != nil {
			return nil, &ErrInvalidKey{fmt.Sprintf("failed to setup unseal key: %v", err)}
		}
	default:
		if err := seal.VerifyRecoveryKey(ctx, combinedKey); err != nil {
			return nil, fmt.Errorf("recovery key verification failed: %w", err)
		}
	}

	storedKeys, err := seal.GetStoredKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to retrieve stored keys: %w", err)
	}

	if allowMissing && storedKeys == nil {
		return nil, nil
	}

	if len(storedKeys) != 1 {
		return nil, fmt.Errorf("expected exactly one stored key, got %d", len(storedKeys))
	}

	return storedKeys[0], nil
}

// AuthenticateRootKey verifies the root key retrieved from a combined unseal
// key against the namespace's barrier.
func (sm *SealManager) AuthenticateRootKey(ctx context.Context, ns *namespace.Namespace, combinedKey []byte) error {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	seal := sm.sealByNamespace[ns.UUID]
	if seal == nil {
		return ErrNotSealable
	}

	rootKey, err := sm.unsealKeyToRootKey(ctx, seal, combinedKey, true, false)
	if err != nil {
		return fmt.Errorf("unable to authenticate: %w", err)
	}

	b := sm.namespaceBarrier(ns.Path)
	if b == nil {
		return ErrNotSealable
	}

	if err := b.VerifyRoot(rootKey); err != nil {
		return fmt.Errorf("root key verification failed: %w", err)
	}

	return nil
}

func (sm *SealManager) InitializeBarrier(ctx context.Context, ns *namespace.Namespace) ([][]byte, error) {
	// Only the lookups need the lock: storing the keys may call a remote KMS,
	// which must not block other requests.
	sm.lock.RLock()
	seal := sm.sealByNamespace[ns.UUID]
	b := sm.namespaceBarrier(ns.Path)
	sm.lock.RUnlock()

	if seal == nil || b == nil {
		return nil, ErrNotSealable
	}

	sealConfig, err := seal.BarrierConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve seal config: %w", err)
	}
	if sealConfig == nil {
		return nil, errors.New("namespace barrier reports initialized but no seal configuration found")
	}

	var sealKey []byte
	var sealKeyShares [][]byte

	if seal.BarrierType() == vaultseal.WrapperTypeShamir {
		sealKey, sealKeyShares, err = sm.core.generateShares(sealConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to generate namespace seal key: %w", err)
		}
	}

	barrierKey, err := b.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate namespace barrier key: %w", err)
	}

	if err := b.Initialize(ctx, barrierKey, sealKey); err != nil {
		return nil, fmt.Errorf("failed to initialize namespace barrier: %w", err)
	}

	if err := b.Unseal(ctx, barrierKey); err != nil {
		return nil, fmt.Errorf("failed to unseal namespace barrier: %w", err)
	}

	if seal.BarrierType() == vaultseal.WrapperTypeShamir {
		shamirWrapper, err := seal.GetShamirWrapper()
		if err != nil {
			return nil, fmt.Errorf("unable to get shamir wrapper: %w", err)
		}
		if err := shamirWrapper.SetAesGcmKeyBytes(sealKey); err != nil {
			return nil, fmt.Errorf("failed to set seal key: %w", err)
		}
	}

	if err := seal.SetStoredKeys(ctx, [][]byte{barrierKey}); err != nil {
		return nil, fmt.Errorf("failed to store keys: %w", err)
	}

	return sealKeyShares, nil
}

// InitializeRecovery stores the recovery configuration of a namespace
// protected by an auto seal and, unless generation is deferred with zero
// shares, generates its recovery key and returns the recovery key shares.
func (sm *SealManager) InitializeRecovery(ctx context.Context, ns *namespace.Namespace, recoveryConfig *SealConfig) ([][]byte, error) {
	seal := sm.NamespaceSeal(ns.UUID)
	if seal == nil {
		return nil, ErrNotSealable
	}
	if !seal.RecoveryKeySupported() {
		return nil, errors.New("namespace seal does not support recovery keys")
	}

	if err := seal.SetRecoveryConfig(ctx, recoveryConfig); err != nil {
		return nil, fmt.Errorf("failed to set recovery config: %w", err)
	}

	if recoveryConfig.SecretShares == 0 {
		return nil, nil
	}

	recoveryKey, recoveryKeyShares, err := sm.core.generateShares(recoveryConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to generate namespace recovery key: %w", err)
	}

	if err := seal.SetRecoveryKey(ctx, recoveryKey); err != nil {
		return nil, fmt.Errorf("failed to set recovery key: %w", err)
	}

	return recoveryKeyShares, nil
}

// UnsealWithStoredKeys unseals the barrier of a namespace protected by an auto
// seal, using the barrier key stored encrypted by its KMS. It returns true only
// if this call unsealed it, so that a single caller runs the post-unseal steps.
func (sm *SealManager) UnsealWithStoredKeys(ctx context.Context, ns *namespace.Namespace) (bool, error) {
	sm.lock.RLock()
	b := sm.namespaceBarrier(ns.Path)
	seal := sm.sealByNamespace[ns.UUID]
	sm.lock.RUnlock()

	if b == nil || seal == nil {
		return false, ErrNotSealable
	}
	if !b.Sealed() {
		return false, nil
	}
	if seal.BarrierType() == vaultseal.WrapperTypeShamir {
		return false, errors.New("shamir sealed namespaces cannot be unsealed with stored keys")
	}

	// Decrypting the stored keys calls the KMS, so it runs without the lock.
	storedKeys, err := seal.GetStoredKeys(ctx)
	if err != nil {
		return false, fmt.Errorf("unable to retrieve stored keys: %w", err)
	}
	if len(storedKeys) != 1 {
		return false, fmt.Errorf("expected exactly one stored key, got %d", len(storedKeys))
	}

	sm.lock.Lock()
	defer sm.lock.Unlock()

	if !b.Sealed() {
		return false, nil
	}
	if err := b.Unseal(ctx, storedKeys[0]); err != nil {
		return false, err
	}

	sm.logger.Info("unsealed namespace with stored keys", "namespace", ns.Path)

	return true, nil
}

// UnsealWithRootKey is used for standby<->active key sharing, passing root
// keys via the request forwarding mechanism.
func (sm *SealManager) UnsealWithRootKey(ctx context.Context, ns *namespace.Namespace, rootKey []byte) error {
	sm.lock.Lock()
	defer sm.lock.Unlock()

	sm.logger.Debug("namespace root key supplied")

	barrier := sm.namespaceBarrier(ns.Path)
	if barrier == nil {
		return ErrNotSealable
	}

	// Check if already unsealed
	if !barrier.Sealed() {
		return nil
	}

	if err := barrier.Unseal(ctx, rootKey); err != nil {
		return err
	}

	sm.logger.Info("unsealed namespace", "namespace", ns.Path)

	return nil
}

// RefreshNamespaceAutoSeal builds the auto seal of a namespace from its stored
// configuration, replacing the one in memory, if any. The configuration may have
// been updated by another node while the namespace was sealed on this one.
func (sm *SealManager) RefreshNamespaceAutoSeal(ctx context.Context, ns *namespace.Namespace) error {
	if sm.NamespaceSeal(ns.UUID) != nil {
		return sm.ReloadNamespaceSeal(ctx, ns)
	}

	sm.lock.RLock()
	pending, ok := sm.pendingAutoUnsealByNamespace[ns.UUID]
	sm.lock.RUnlock()
	if !ok {
		return ErrNotSealable
	}
	return sm.SetSeal(ctx, &pending.sealConfig, ns, false)
}

// isAutoSealedLocked reports whether a namespace is protected by an auto seal,
// including a namespace still waiting for its first successful unseal. The
// caller must hold the lock.
func (sm *SealManager) isAutoSealedLocked(nsUUID string) bool {
	if s := sm.sealByNamespace[nsUUID]; s != nil {
		return s.BarrierType() != vaultseal.WrapperTypeShamir
	}
	_, pending := sm.pendingAutoUnsealByNamespace[nsUUID]
	return pending
}

// autoSealConfig returns the barrier seal configuration of a namespace protected
// by an auto seal, which always has a single stored key.
func (sm *SealManager) autoSealConfig(nsUUID string) *SealConfig {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	config := &SealConfig{SecretShares: 1, SecretThreshold: 1}
	if s := sm.sealByNamespace[nsUUID]; s != nil {
		config.Type = s.BarrierType().String()
	} else if pending, ok := sm.pendingAutoUnsealByNamespace[nsUUID]; ok {
		config.Type = pending.sealConfig.Type
	}
	return config
}

// IsAutoSealed reports whether a namespace is protected by an auto seal.
func (sm *SealManager) IsAutoSealed(nsUUID string) bool {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	return sm.isAutoSealedLocked(nsUUID)
}

// NamespacesWithKeys is a list of namespace UUIDs which have been unsealed.
func (sm *SealManager) NamespacesWithKeys() []string {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	var namespaces []string
	sm.barrierByNamespacePath.Walk(func(_ string, b any) bool {
		if b == nil {
			return false
		}

		nsBarrier := b.(barrier.SecurityBarrier)
		ns := nsBarrier.Namespace()
		if nsBarrier.Sealed() || ns.UUID == namespace.RootNamespaceUUID {
			// Skip sealed or root namespaces
			return false
		}
		if sm.isAutoSealedLocked(ns.UUID) {
			// Auto sealed namespaces are unsealed by every node through its
			// own KMS, never through root key sharing.
			return false
		}

		namespaces = append(namespaces, ns.UUID)
		return false
	})

	return namespaces
}

// NamespacesMissingKeys is a list of namespace UUIDs which are currently sealed.
func (sm *SealManager) NamespacesMissingKeys() []string {
	sm.lock.RLock()
	defer sm.lock.RUnlock()

	var namespaces []string
	sm.barrierByNamespacePath.Walk(func(_ string, b any) bool {
		if b == nil {
			return false
		}

		nsBarrier := b.(barrier.SecurityBarrier)
		ns := nsBarrier.Namespace()
		if !nsBarrier.Sealed() || ns.UUID == namespace.RootNamespaceUUID {
			// Skip unsealed or root namespaces.
			return false
		}
		if sm.isAutoSealedLocked(ns.UUID) {
			// Auto sealed namespaces are unsealed by every node through its
			// own KMS, never through root key sharing.
			return false
		}

		namespaces = append(namespaces, ns.UUID)
		return false
	})

	return namespaces
}

// GetRootKey yields the underlying root key of the barrier for the given
// namespace.
func (sm *SealManager) GetRootKey(ctx context.Context, ns *namespace.Namespace) ([]byte, error) {
	sm.lock.Lock()
	defer sm.lock.Unlock()

	if ns.ID == namespace.RootNamespaceID {
		return nil, errors.New("refusing to return root namespace's root key")
	}

	v, exists := sm.barrierByNamespacePath.Get(ns.Path)
	if !exists {
		return nil, ErrNotInit
	}

	b := v.(barrier.SecurityBarrier)
	keyring, err := b.Keyring()
	if err != nil {
		return nil, err
	}

	return keyring.RootKey(), nil
}

// NamespacesWithKeys returns the list of namespaces with keys locally known
// by this node and are thus unsealed. This ignores non-sealed namespaces.
func (c *Core) NamespacesWithKeys() []string {
	c.stateLock.RLock()
	defer c.stateLock.RUnlock()

	activeCtx := c.activeContext.Load()
	if c.Sealed() || activeCtx.Err() != nil {
		return nil
	}

	return c.sealManager.NamespacesWithKeys()
}

// NamespacesMissingKeys returns the list of namespaces which are currently
// sealed and thus missing root keys.
func (c *Core) NamespacesMissingKeys() []string {
	c.stateLock.RLock()
	defer c.stateLock.RUnlock()

	activeCtx := c.activeContext.Load()
	if c.Sealed() || activeCtx.Err() != nil {
		return nil
	}

	return c.sealManager.NamespacesMissingKeys()
}

// namespaceUnsealKeyPath contain a formatting directive to allow binding the
// actual namespace's UUID to the AAD of the encryption context. These paths
// should not be used by actual system paths and are synthetically used by the
// external encryption exposed by the barrier.
const namespaceUnsealKeyPath = "[internal]core/namespace/forwarded-root-key/%v"

// SetNamespaceKeys loads keys sent via GRPC from the other node, which may
// be an active or standby node. Keys for namespaces which are already
// unsealed are ignored, though we try to filter these out to prevent them
// appearing on the wire.
//
// Most operations use the node's active context, but we check for rpc
// cancellation and bail early if necessary.
func (c *Core) SetNamespaceKeys(rpcCtx context.Context, keys map[string][]byte) error {
	c.stateLock.RLock()
	defer c.stateLock.RUnlock()

	activeCtx := c.activeContext.Load()
	if c.Sealed() || activeCtx.Err() != nil {
		return errors.New("instance is sealed or context is not yet active")
	}

	// We don't want to continue past rpcCtx, but also need to be terminated
	// by active context cancellation. Use the same trick as request
	// handling.
	ctx, cancel := context.WithCancel(activeCtx)
	stop := context.AfterFunc(rpcCtx, cancel)
	defer stop()

	var errs error
	for uuid, encRootKey := range keys {
		if c.sealManager.IsAutoSealed(uuid) {
			c.logger.Debug("ignoring shared root key of a namespace protected by an auto seal", "uuid", uuid)
			continue
		}

		rootKey, err := c.barrier.Decrypt(ctx, fmt.Sprintf(namespaceUnsealKeyPath, uuid), encRootKey)
		if err != nil {
			errs = multierror.Append(errs, fmt.Errorf("for namespace %v: failed to decrypt root key: %w", uuid, err))
			continue
		}

		ns, nsErr := c.namespaceStore.GetNamespace(ctx, uuid)
		if nsErr != nil {
			errs = multierror.Append(errs, fmt.Errorf("for namespace %v: %w", uuid, nsErr))
			continue
		}

		if ns.ManuallySealed {
			c.logger.Debug("skipping unsealing namespace which has been manually sealed", "path", ns.Path, "uuid", uuid)
			continue
		}

		// Because we have a root key here, we can't call UnsealNamespace(...)
		// as that expects a key share.
		if err := c.sealManager.UnsealWithRootKey(ctx, ns, rootKey); err != nil {
			errs = multierror.Append(errs, fmt.Errorf("for namespace %v: %w", uuid, err))
			continue
		}

		go func() {
			if err := c.namespaceStore.unsealNamespace(c.activeContext.Load(), ns); err != nil {
				c.logger.Error("failed to load namespace after unseal", "error", err, "ns", uuid)
			}
		}()
	}

	return errs
}

// NamespaceKeys returns the root keys for the given namespaces, encrypted
// with the barrier keyring. This ensures that, as long as the root barrier
// keyring's integrity remains, even keys over a compromised GRPC connection
// should remain secure, though we enforce TLS for GRPC everywhere.
func (c *Core) NamespaceKeys(rpcCtx context.Context, namespaces []string) (map[string][]byte, error) {
	c.stateLock.RLock()
	defer c.stateLock.RUnlock()

	activeCtx := c.activeContext.Load()
	if c.Sealed() || activeCtx.Err() != nil {
		return nil, errors.New("instance is sealed or context is not yet active")
	}

	// We don't want to continue past rpcCtx, but also need to be terminated
	// by active context cancellation. Use the same trick as request
	// handling.
	ctx, cancel := context.WithCancel(activeCtx)
	stop := context.AfterFunc(rpcCtx, cancel)
	defer stop()

	var errs error
	rootKeys := make(map[string][]byte, len(namespaces))

	for _, uuid := range namespaces {
		if c.sealManager.IsAutoSealed(uuid) {
			// Every node unseals these namespaces through its own KMS.
			continue
		}

		ns, err := c.namespaceStore.GetNamespace(ctx, uuid)
		switch {
		case err != nil:
			errs = multierror.Append(errs, fmt.Errorf("for namespace %v: %w", uuid, err))
			continue
		case ns == nil:
			continue
		}

		rootKey, err := c.sealManager.GetRootKey(ctx, ns)
		switch {
		case errors.Is(err, barrier.ErrBarrierSealed):
			continue
		case err != nil:
			errs = multierror.Append(errs, fmt.Errorf("for namespace %v: %w", uuid, err))
			continue
		}

		encRootKey, err := c.barrier.Encrypt(ctx, fmt.Sprintf(namespaceUnsealKeyPath, uuid), rootKey)
		if err != nil {
			errs = multierror.Append(errs, fmt.Errorf("for namespace %v: failed to encrypt root key: %w", uuid, err))
		}

		rootKeys[uuid] = encRootKey
	}

	return rootKeys, errs
}
