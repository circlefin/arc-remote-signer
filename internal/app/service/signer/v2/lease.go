// Copyright (c) 2026, Circle Internet Group, Inc.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:generate mockgen -source=lease.go -destination=lease_mock.go -package=v2

package v2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"sync/atomic"
	"time"

	watermarkrepo "github.com/circlefin/arc-remote-signer/internal/app/repository/watermark"
	"github.com/circlefin/arc-remote-signer/internal/common/logging"
	"github.com/circlefin/arc-remote-signer/internal/common/replica"
	"github.com/circlefin/arc-remote-signer/internal/common/watermark"
	"github.com/circlefin/arc-remote-signer/proto/pb/signerv2"
	"golang.org/x/sync/semaphore"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
)

const (
	maxLeaseWriteAttempts = 5
	maxLeaseTTLMS         = 30_000
	errLeaseRepository    = "lease repository failure"
)

// LeaseConfig controls lease RPCs for a validator.
type LeaseConfig struct {
	Enabled               bool     `json:"enabled" mapstructure:"enabled"`
	TTLMS                 int64    `json:"ttlMS" mapstructure:"ttlMS"`
	PermittedReplicaNames []string `json:"permittedReplicaNames" mapstructure:"permittedReplicaNames"`
}

// IsEnabled reports whether the operator enabled lease RPCs.
func (c *LeaseConfig) IsEnabled() bool {
	return c != nil && c.Enabled
}

// Validate checks lease settings without choosing a timer default.
func (c *LeaseConfig) Validate() error {
	if !c.IsEnabled() {
		return nil
	}
	if c.TTLMS <= 0 {
		return errors.New("lease ttlMS must be positive")
	}
	if c.TTLMS > maxLeaseTTLMS {
		return fmt.Errorf("lease ttlMS must be at most %d", maxLeaseTTLMS)
	}
	if len(c.PermittedReplicaNames) == 0 {
		return errors.New("lease permittedReplicaNames is required")
	}
	names := make(map[replica.ID]struct{}, len(c.PermittedReplicaNames))
	for _, name := range c.PermittedReplicaNames {
		id, err := replica.NewID(name)
		if err != nil {
			return fmt.Errorf("invalid lease replica name: %w", err)
		}
		if _, exists := names[id]; exists {
			return errors.New("lease replica names must be unique")
		}
		names[id] = struct{}{}
	}
	return nil
}

// LeaseStore is the durable state needed by the lease RPCs.
type LeaseStore interface {
	RecordCall(context.Context, replica.ID, []byte, int64, int64, uint64) error
	ReadLease(context.Context) (watermarkrepo.Lease, bool, error)
	Grant(context.Context, replica.ID, []byte, int64, int64) (bool, error)
	Renew(context.Context, replica.ID, []byte, int64, int64) (bool, error)
	Release(context.Context, replica.ID, []byte) (bool, error)
	Revoke(context.Context, replica.ID, int64, int64) (bool, error)
}

// HeightOwnerReader supplies a current, strongly consistent owner snapshot.
type HeightOwnerReader interface {
	ReadHeightOwner(context.Context) (watermark.Ownership, error)
}

// LeaseDependencies configures lease RPCs. Passing nil to New leaves them unimplemented.
type LeaseDependencies struct {
	Config      *LeaseConfig
	Store       LeaseStore
	HeightOwner HeightOwnerReader
	Now         func() time.Time
}

type leaseSettings struct {
	// Session mutations take sessionPermit before statePermit. Sign takes only statePermit.
	sessionPermit *semaphore.Weighted
	statePermit   *semaphore.Weighted
	current       *watermarkrepo.Lease
	hold          *phaseOneHold
	// Release writes under both permits. Signing and acquisition each read under one.
	unconfirmedReleases map[leaseSession]struct{}

	ttlMS       int64
	names       map[replica.ID]struct{}
	store       LeaseStore
	heightOwner HeightOwnerReader
	now         func() time.Time
}

type leaseSession struct {
	name replica.ID
	id   string
}

type phaseOneHold struct {
	name        replica.ID
	lastSignAt  int64
	connections map[*signingConnection]struct{}
}

type signingConnectionKey struct{}
type signingConnection struct{ closed atomic.Bool }

// NewSigningConnectionStats tracks the connections that sustain a phase-1 hold.
func NewSigningConnectionStats() stats.Handler {
	return signingConnectionStats{}
}

type signingConnectionStats struct{}

func (signingConnectionStats) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return context.WithValue(ctx, signingConnectionKey{}, &signingConnection{})
}

func (signingConnectionStats) HandleConn(ctx context.Context, event stats.ConnStats) {
	if _, ended := event.(*stats.ConnEnd); ended {
		ctx.Value(signingConnectionKey{}).(*signingConnection).closed.Store(true)
	}
}

func (signingConnectionStats) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

func (signingConnectionStats) HandleRPC(context.Context, stats.RPCStats) {}

func (l *leaseSettings) activeHold(now int64) *phaseOneHold {
	if l.hold == nil {
		return nil
	}
	if now-l.hold.lastSignAt >= l.ttlMS {
		l.hold = nil
		return nil
	}
	for conn := range l.hold.connections {
		if conn != nil && conn.closed.Load() {
			delete(l.hold.connections, conn)
		}
	}
	if len(l.hold.connections) == 0 {
		l.hold = nil
	}
	return l.hold
}

// InitializeLease loads the durable lease before the host starts accepting requests.
func (s *Service) InitializeLease(ctx context.Context) error {
	if s.lease == nil {
		return nil
	}
	if err := s.lease.statePermit.Acquire(ctx, 1); err != nil {
		return err
	}
	defer s.lease.statePermit.Release(1)
	_, err := s.lease.readCurrent(ctx)
	return err
}

// readCurrent refreshes the cache while statePermit is held. A failed read leaves it invalid.
func (l *leaseSettings) readCurrent(ctx context.Context) (watermarkrepo.Lease, error) {
	l.current = nil
	current, _, err := l.store.ReadLease(ctx)
	if err == nil {
		l.current = &current
	}
	return current, err
}

func (s *Service) checkSigningLease(ctx context.Context, name replica.ID, sessionID []byte) error {
	refused := status.Error(codes.PermissionDenied, "not lease holder")
	if s.lease == nil {
		if len(sessionID) != 0 {
			return refused
		}
		return nil
	}
	l := s.lease
	if err := l.statePermit.Acquire(ctx, 1); err != nil {
		return status.FromContextError(err).Err()
	}
	defer l.statePermit.Release(1)
	if _, retired := l.unconfirmedReleases[leaseSession{name: name, id: string(sessionID)}]; retired {
		return refused
	}
	if l.current == nil {
		if _, err := l.readCurrent(ctx); err != nil {
			return leaseStorageError(ctx, err)
		}
	}
	now := l.now().UnixMilli()
	current := l.current
	if current.Holder != "" && current.ExpiresAt > now {
		if current.Holder == name.String() && bytes.Equal(current.SessionID, sessionID) && len(sessionID) != 0 {
			return nil
		}
		return refused
	}
	if len(sessionID) != 0 || (current.RevokedName == name.String() && current.RevocationEndsAt > now) {
		return refused
	}

	// ADR-0007 preserves Phase 1 signing during a staged upgrade.
	// AcquireOrRenewLease checks permittedReplicaNames when the node switches to a lease.
	hold := l.activeHold(now)
	if hold != nil && hold.name != name {
		return refused
	}
	if hold == nil {
		hold = &phaseOneHold{name: name, connections: make(map[*signingConnection]struct{})}
		l.hold = hold
	}
	hold.lastSignAt = now
	conn, _ := ctx.Value(signingConnectionKey{}).(*signingConnection)
	hold.connections[conn] = struct{}{}
	return nil
}

func newLeaseSettings(deps *LeaseDependencies) (*leaseSettings, error) {
	if deps == nil {
		return nil, nil
	}
	if !deps.Config.IsEnabled() {
		return nil, errors.New("lease RPCs must be enabled when lease dependencies are supplied")
	}
	if err := deps.Config.Validate(); err != nil {
		return nil, err
	}
	if deps.Store == nil || deps.HeightOwner == nil {
		return nil, errors.New("lease store and height owner reader are required")
	}
	names := make(map[replica.ID]struct{}, len(deps.Config.PermittedReplicaNames))
	for _, name := range deps.Config.PermittedReplicaNames {
		id, _ := replica.NewID(name)
		names[id] = struct{}{}
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	return &leaseSettings{
		sessionPermit: semaphore.NewWeighted(1),
		statePermit:   semaphore.NewWeighted(1),
		ttlMS:         deps.Config.TTLMS,
		names:         names,
		store:         deps.Store,
		heightOwner:   deps.HeightOwner,
		now:           now,
	}, nil
}

// AcquireOrRenewLease records the caller's session and applies the lease rules.
func (s *Service) AcquireOrRenewLease(ctx context.Context, req *signerv2.AcquireOrRenewLeaseRequest) (*signerv2.AcquireOrRenewLeaseResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid lease request")
	}
	if err := s.validator.Validate(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid lease request")
	}
	name, err := replica.NewID(req.ReplicaName)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid replica name")
	}
	if s.lease == nil {
		return nil, status.Error(codes.Unimplemented, "lease service is not configured")
	}
	if _, allowed := s.lease.names[name]; !allowed {
		return nil, status.Error(codes.FailedPrecondition, "replica name not permitted")
	}
	recordedAt := s.lease.now().UnixMilli()
	if recordedAt < 0 || s.lease.ttlMS > math.MaxInt64-recordedAt {
		return nil, leaseStorageError(ctx, errors.New("invalid lease clock or expiry"))
	}
	admittedUntil := recordedAt + s.lease.ttlMS
	if err := s.lease.sessionPermit.Acquire(ctx, 1); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer s.lease.sessionPermit.Release(1)
	if _, retired := s.lease.unconfirmedReleases[leaseSession{name: name, id: string(req.SessionId)}]; retired {
		return nil, status.Error(codes.FailedPrecondition, "lease release unconfirmed; use a new session ID")
	}
	if s.lease.now().UnixMilli() >= admittedUntil {
		return nil, leaseStorageError(ctx, errors.New("lease request exceeded its admission window"))
	}
	err = s.lease.store.RecordCall(ctx, name, req.SessionId, recordedAt, s.lease.ttlMS, req.DecidedHeight)
	if errors.Is(err, watermarkrepo.ErrDuplicateName) {
		response, responseErr := s.newLeaseResponse(ctx)
		if responseErr != nil {
			return nil, responseErr
		}
		response.Refusal = signerv2.LeaseRefusal_LEASE_REFUSAL_DUPLICATE_NAME
		return response, nil
	}
	if err != nil {
		return nil, leaseStorageError(ctx, err)
	}
	response, responseErr := s.newLeaseResponse(ctx)
	if responseErr != nil {
		return nil, responseErr
	}
	if err := s.lease.statePermit.Acquire(ctx, 1); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer s.lease.statePermit.Release(1)
	for attempt := 0; attempt < maxLeaseWriteAttempts; attempt++ {
		current, readErr := s.lease.readCurrent(ctx)
		if readErr != nil {
			return nil, leaseStorageError(ctx, readErr)
		}
		now := s.lease.now().UnixMilli()
		if now < 0 || now >= admittedUntil {
			return nil, leaseStorageError(ctx, errors.New("invalid lease clock or expiry"))
		}
		remainingMS := admittedUntil - now
		if current.RevokedName == name.String() && current.RevocationEndsAt > now {
			retry := uint64(current.RevocationEndsAt - now)
			response.Refusal = signerv2.LeaseRefusal_LEASE_REFUSAL_REVOKED
			response.RetryAfterMs = &retry
			return response, nil
		}
		if current.Holder == name.String() && bytes.Equal(current.SessionID, req.SessionId) && current.ExpiresAt > now {
			s.lease.current = nil
			renewed, renewErr := s.lease.store.Renew(ctx, name, req.SessionId, now, remainingMS)
			if renewErr != nil {
				return nil, leaseStorageError(ctx, renewErr)
			}
			if renewed {
				current.ExpiresAt = admittedUntil
				s.lease.current = &current
				return s.grantedLeaseResponse(ctx, response, name, admittedUntil)
			}
			fresh, freshErr := s.lease.readCurrent(ctx)
			if freshErr != nil {
				return nil, leaseStorageError(ctx, freshErr)
			}
			if fresh.Holder == name.String() && bytes.Equal(fresh.SessionID, req.SessionId) && fresh.ExpiresAt >= admittedUntil {
				return s.grantedLeaseResponse(ctx, response, name, admittedUntil)
			}
			continue
		}
		if hold := s.lease.activeHold(now); hold != nil && hold.name != name {
			response.Refusal = signerv2.LeaseRefusal_LEASE_REFUSAL_HELD_BY_OTHER
			return response, nil
		}
		if current.Holder == "" || current.ExpiresAt <= now {
			s.lease.current = nil
			granted, grantErr := s.lease.store.Grant(ctx, name, req.SessionId, now, remainingMS)
			if grantErr != nil {
				return nil, leaseStorageError(ctx, grantErr)
			}
			if granted {
				current.Holder = name.String()
				current.SessionID = bytes.Clone(req.SessionId)
				current.ExpiresAt = admittedUntil
				s.lease.current = &current
				return s.grantedLeaseResponse(ctx, response, name, admittedUntil)
			}
			continue
		}
		response.Refusal = signerv2.LeaseRefusal_LEASE_REFUSAL_HELD_BY_OTHER
		return response, nil
	}
	getLogger().Error(ctx, "lease contention retry limit reached", logging.Entries{
		"attempts": maxLeaseWriteAttempts,
	})
	return nil, status.Error(codes.Internal, errLeaseRepository)
}

func (s *Service) newLeaseResponse(ctx context.Context) (*signerv2.AcquireOrRenewLeaseResponse, error) {
	owner, err := s.lease.heightOwner.ReadHeightOwner(ctx)
	if err != nil {
		return nil, leaseStorageError(ctx, err)
	}
	response := &signerv2.AcquireOrRenewLeaseResponse{TtlMs: uint64(s.lease.ttlMS)}
	if owner.ReplicaName != "" {
		response.HeightOwner = &signerv2.HeightOwner{Height: owner.Height, ReplicaName: owner.ReplicaName}
	}
	return response, nil
}

func (s *Service) grantedLeaseResponse(ctx context.Context, response *signerv2.AcquireOrRenewLeaseResponse, name replica.ID, admittedUntil int64) (*signerv2.AcquireOrRenewLeaseResponse, error) {
	// A confirmed retry also completes the handoff after an uncertain grant.
	if hold := s.lease.hold; hold != nil && hold.name == name {
		s.lease.hold = nil
	}
	now := s.lease.now().UnixMilli()
	if now >= admittedUntil {
		return nil, leaseStorageError(ctx, errors.New("lease request exceeded its admission window"))
	}
	response.Granted = true
	return response, nil
}

// ReleaseLease frees only this process's lease and matching session.
func (s *Service) ReleaseLease(ctx context.Context, req *signerv2.ReleaseLeaseRequest) (*signerv2.ReleaseLeaseResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid lease request")
	}
	if err := s.validator.Validate(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid lease request")
	}
	name, err := replica.NewID(req.ReplicaName)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid replica name")
	}
	if s.lease == nil {
		return nil, status.Error(codes.Unimplemented, "lease service is not configured")
	}
	if err := s.lease.sessionPermit.Acquire(ctx, 1); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer s.lease.sessionPermit.Release(1)
	if err := s.lease.statePermit.Acquire(ctx, 1); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer s.lease.statePermit.Release(1)
	s.lease.current = nil
	if released, err := s.lease.store.Release(ctx, name, req.SessionId); err != nil {
		if !released {
			// A delayed release can still match this session if it acquires again.
			if s.lease.unconfirmedReleases == nil {
				s.lease.unconfirmedReleases = make(map[leaseSession]struct{})
			}
			s.lease.unconfirmedReleases[leaseSession{name: name, id: string(req.SessionId)}] = struct{}{}
		}
		return nil, leaseStorageError(ctx, err)
	}
	return &signerv2.ReleaseLeaseResponse{}, nil
}

// RevokeLease revokes the holder under the same lock used for signing admission.
func (s *Service) RevokeLease(ctx context.Context, name replica.ID, durationMS int64) (bool, error) {
	if s.lease == nil {
		return false, status.Error(codes.Unimplemented, "lease service is not configured")
	}
	l := s.lease
	if err := l.statePermit.Acquire(ctx, 1); err != nil {
		return false, err
	}
	defer l.statePermit.Release(1)
	l.current = nil
	return l.store.Revoke(ctx, name, l.now().UnixMilli(), durationMS)
}

func leaseStorageError(ctx context.Context, err error) error {
	getLogger().ErrorErr(ctx, errLeaseRepository, err, nil)
	return status.Error(codes.Internal, errLeaseRepository)
}
