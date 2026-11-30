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

package v2

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	watermarkrepo "github.com/circlefin/arc-remote-signer/internal/app/repository/watermark"
	"github.com/circlefin/arc-remote-signer/internal/common/replica"
	"github.com/circlefin/arc-remote-signer/internal/common/watermark"
	"github.com/circlefin/arc-remote-signer/proto/pb/signerv2"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
)

func newLeaseServiceForTest(t *testing.T, store LeaseStore, owners HeightOwnerReader, now *int64) *Service {
	t.Helper()
	ctrl := gomock.NewController(t)
	service, err := New(NewMockBaseSigner(ctrl), watermark.NewMockOwnedAdvancer(ctrl), &LeaseDependencies{
		Config: &LeaseConfig{Enabled: true, TTLMS: 1000, PermittedReplicaNames: []string{"a", "b"}}, Store: store, HeightOwner: owners, Now: func() time.Time { return time.UnixMilli(*now) },
	})
	require.NoError(t, err)
	return service
}
func leaseRequest() *signerv2.AcquireOrRenewLeaseRequest {
	return &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "a", SessionId: []byte("sid"), DecidedHeight: 5}
}
func ownedLease(expiry int64) watermarkrepo.Lease {
	return watermarkrepo.Lease{Holder: "a", SessionID: []byte("sid"), ExpiresAt: expiry}
}

func TestAcquireOrRenewLeaseRules(t *testing.T) {
	ctx := context.Background()
	a, err := replica.NewID("a")
	require.NoError(t, err)
	failure := errors.New("storage unavailable")
	tests := []struct {
		name                  string
		recordErr, errorOwner error
		setup                 func(*MockLeaseStore)
		granted               bool
		refusal               signerv2.LeaseRefusal
		code                  codes.Code
	}{
		{name: "free lease", setup: func(s *MockLeaseStore) {
			s.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil)
			s.EXPECT().Grant(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(true, nil)
		}, granted: true},
		{name: "renewal", setup: func(s *MockLeaseStore) {
			s.EXPECT().ReadLease(ctx).Return(ownedLease(10500), true, nil)
			s.EXPECT().Renew(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(true, nil)
		}, granted: true},
		{name: "duplicate has priority", recordErr: watermarkrepo.ErrDuplicateName, refusal: signerv2.LeaseRefusal_LEASE_REFUSAL_DUPLICATE_NAME},
		{name: "other holder", setup: func(s *MockLeaseStore) {
			s.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{Holder: "b", SessionID: []byte("other"), ExpiresAt: 11000}, true, nil)
		}, refusal: signerv2.LeaseRefusal_LEASE_REFUSAL_HELD_BY_OTHER},
		{name: "same name different session", setup: func(s *MockLeaseStore) {
			l := ownedLease(11000)
			l.SessionID = []byte("other")
			s.EXPECT().ReadLease(ctx).Return(l, true, nil)
		}, refusal: signerv2.LeaseRefusal_LEASE_REFUSAL_HELD_BY_OTHER},
		{name: "revoked free", setup: func(s *MockLeaseStore) {
			s.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{RevokedName: "a", RevocationEndsAt: 11000}, true, nil)
		}, refusal: signerv2.LeaseRefusal_LEASE_REFUSAL_REVOKED},
		{name: "revoked before other holder", setup: func(s *MockLeaseStore) {
			s.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{Holder: "b", ExpiresAt: 11000, RevokedName: "a", RevocationEndsAt: 11000}, true, nil)
		}, refusal: signerv2.LeaseRefusal_LEASE_REFUSAL_REVOKED},
		{name: "record failure", recordErr: failure, code: codes.Internal},
		{name: "owner failure", errorOwner: failure, code: codes.Internal},
		{name: "read failure", setup: func(s *MockLeaseStore) { s.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, failure) }, code: codes.Internal},
		{name: "grant failure", setup: func(s *MockLeaseStore) {
			s.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil)
			s.EXPECT().Grant(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(false, failure)
		}, code: codes.Internal},
		{name: "renewal failure", setup: func(s *MockLeaseStore) {
			s.EXPECT().ReadLease(ctx).Return(ownedLease(10500), true, nil)
			s.EXPECT().Renew(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(false, failure)
		}, code: codes.Internal},
		{name: "later renewal already covers TTL", setup: func(s *MockLeaseStore) {
			gomock.InOrder(s.EXPECT().ReadLease(ctx).Return(ownedLease(10500), true, nil), s.EXPECT().Renew(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(false, nil), s.EXPECT().ReadLease(ctx).Return(ownedLease(12000), true, nil))
		}, granted: true},
		{name: "unexpired alone does not cover TTL", setup: func(s *MockLeaseStore) {
			gomock.InOrder(s.EXPECT().ReadLease(ctx).Return(ownedLease(10500), true, nil), s.EXPECT().Renew(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(false, nil), s.EXPECT().ReadLease(ctx).Return(ownedLease(10500), true, nil), s.EXPECT().ReadLease(ctx).Return(ownedLease(10500), true, nil), s.EXPECT().Renew(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(true, nil))
		}, granted: true},
		{name: "revoke during renewal", setup: func(s *MockLeaseStore) {
			revoked := watermarkrepo.Lease{RevokedName: "a", RevocationEndsAt: 11000}
			gomock.InOrder(s.EXPECT().ReadLease(ctx).Return(ownedLease(10500), true, nil), s.EXPECT().Renew(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(false, nil), s.EXPECT().ReadLease(ctx).Return(revoked, true, nil), s.EXPECT().ReadLease(ctx).Return(revoked, true, nil))
		}, refusal: signerv2.LeaseRefusal_LEASE_REFUSAL_REVOKED},
		{name: "renewal refresh failure", setup: func(s *MockLeaseStore) {
			gomock.InOrder(s.EXPECT().ReadLease(ctx).Return(ownedLease(10500), true, nil), s.EXPECT().Renew(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(false, nil), s.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, failure))
		}, code: codes.Internal},
		{name: "grant races with holder", setup: func(s *MockLeaseStore) {
			gomock.InOrder(s.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil), s.EXPECT().Grant(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(false, nil), s.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{Holder: "b", ExpiresAt: 11000}, true, nil))
		}, refusal: signerv2.LeaseRefusal_LEASE_REFUSAL_HELD_BY_OTHER},
		{name: "bounded contention", setup: func(s *MockLeaseStore) {
			s.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil).Times(maxLeaseWriteAttempts)
			s.EXPECT().Grant(ctx, a, []byte("sid"), int64(10000), int64(1000)).Return(false, nil).Times(maxLeaseWriteAttempts)
		}, code: codes.Internal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			store := NewMockLeaseStore(ctrl)
			owners := NewMockHeightOwnerReader(ctrl)
			now := int64(10000)
			service := newLeaseServiceForTest(t, store, owners, &now)
			store.EXPECT().RecordCall(ctx, a, []byte("sid"), now, int64(1000), uint64(5)).Return(tt.recordErr)
			if tt.recordErr == nil || errors.Is(tt.recordErr, watermarkrepo.ErrDuplicateName) {
				owners.EXPECT().ReadHeightOwner(ctx).Return(watermark.Ownership{Height: 42, ReplicaName: "b"}, tt.errorOwner)
			}
			if tt.setup != nil {
				tt.setup(store)
			}
			got, err := service.AcquireOrRenewLease(ctx, leaseRequest())
			require.Equal(t, tt.code, status.Code(err))
			if tt.code != codes.OK {
				require.Equal(t, "lease repository failure", status.Convert(err).Message())
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.granted, got.Granted)
			require.Equal(t, tt.refusal, got.Refusal)
			require.Equal(t, uint64(1000), got.TtlMs)
			require.Equal(t, &signerv2.HeightOwner{Height: 42, ReplicaName: "b"}, got.HeightOwner)
			if tt.refusal == signerv2.LeaseRefusal_LEASE_REFUSAL_REVOKED {
				require.NotNil(t, got.RetryAfterMs)
				require.Equal(t, uint64(1000), *got.RetryAfterMs)
			} else {
				require.Nil(t, got.RetryAfterMs)
			}
		})
	}
}

func TestLeaseRequestValidation(t *testing.T) {
	tests := []struct {
		name string
		req  *signerv2.AcquireOrRenewLeaseRequest
		code codes.Code
	}{
		{"nil", nil, codes.InvalidArgument}, {"missing session", &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "a"}, codes.InvalidArgument},
		{"long session", &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "a", SessionId: make([]byte, 65)}, codes.InvalidArgument},
		{"bad name", &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "a b", SessionId: []byte("sid")}, codes.InvalidArgument},
		{"unpermitted name", &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "c", SessionId: []byte("sid")}, codes.FailedPrecondition},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			now := int64(10000)
			s := newLeaseServiceForTest(t, NewMockLeaseStore(ctrl), NewMockHeightOwnerReader(ctrl), &now)
			_, err := s.AcquireOrRenewLease(context.Background(), tt.req)
			require.Equal(t, tt.code, status.Code(err))
		})
	}
}

func TestLeaseConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *LeaseConfig
		wantErr bool
	}{
		{"nil", nil, false}, {"absent", &LeaseConfig{}, false}, {"disabled with staged settings", &LeaseConfig{TTLMS: 1000}, false}, {"enabled with no settings", &LeaseConfig{Enabled: true}, true}, {"names only", &LeaseConfig{Enabled: true, PermittedReplicaNames: []string{"a"}}, true},
		{"TTL only", &LeaseConfig{Enabled: true, TTLMS: 1000}, true}, {"negative TTL", &LeaseConfig{Enabled: true, TTLMS: -1, PermittedReplicaNames: []string{"a"}}, true},
		{"invalid name", &LeaseConfig{Enabled: true, TTLMS: 1000, PermittedReplicaNames: []string{"a b"}}, true}, {"duplicate name", &LeaseConfig{Enabled: true, TTLMS: 1000, PermittedReplicaNames: []string{"a", "a"}}, true},
		{"configured", &LeaseConfig{Enabled: true, TTLMS: 1000, PermittedReplicaNames: []string{"a"}}, false},
		{"maximum TTL", &LeaseConfig{Enabled: true, TTLMS: 30000, PermittedReplicaNames: []string{"a"}}, false},
		{"above maximum TTL", &LeaseConfig{Enabled: true, TTLMS: 30001, PermittedReplicaNames: []string{"a"}}, true},
		{"disabled above maximum TTL", &LeaseConfig{TTLMS: 30001, PermittedReplicaNames: []string{"a"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
	t.Run("missing dependencies", func(t *testing.T) {
		_, err := newLeaseSettings(&LeaseDependencies{})
		require.Error(t, err)
		_, err = newLeaseSettings(&LeaseDependencies{Config: &LeaseConfig{Enabled: true, TTLMS: 1000, PermittedReplicaNames: []string{"a"}}})
		require.Error(t, err)
	})
}

func TestReleaseLeaseRules(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"a", "removed-name"} {
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			store := NewMockLeaseStore(ctrl)
			now := int64(10000)
			s := newLeaseServiceForTest(t, store, NewMockHeightOwnerReader(ctrl), &now)
			id, err := replica.NewID(name)
			require.NoError(t, err)
			store.EXPECT().Release(ctx, id, []byte("sid")).Return(false, nil)
			_, err = s.ReleaseLease(ctx, &signerv2.ReleaseLeaseRequest{ReplicaName: name, SessionId: []byte("sid")})
			require.NoError(t, err)
		})
	}
	t.Run("storage failure", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		store := NewMockLeaseStore(ctrl)
		now := int64(10000)
		s := newLeaseServiceForTest(t, store, NewMockHeightOwnerReader(ctrl), &now)
		id, _ := replica.NewID("a")
		store.EXPECT().Release(ctx, id, []byte("sid")).Return(false, errors.New("unavailable"))
		_, err := s.ReleaseLease(ctx, &signerv2.ReleaseLeaseRequest{ReplicaName: "a", SessionId: []byte("sid")})
		require.Equal(t, codes.Internal, status.Code(err))
	})
	t.Run("invalid", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		now := int64(10000)
		s := newLeaseServiceForTest(t, NewMockLeaseStore(ctrl), NewMockHeightOwnerReader(ctrl), &now)
		for _, req := range []*signerv2.ReleaseLeaseRequest{nil, {}, {ReplicaName: "a", SessionId: make([]byte, 65)}} {
			_, err := s.ReleaseLease(ctx, req)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
		}
	})
}

func TestLeaseAcquireRejectsStaleAdmission(t *testing.T) {
	for _, slow := range []string{"record", "owner", "read"} {
		t.Run(slow, func(t *testing.T) {
			ctx := context.Background()
			ctrl := gomock.NewController(t)
			store := NewMockLeaseStore(ctrl)
			owners := NewMockHeightOwnerReader(ctrl)
			now := int64(10000)
			s := newLeaseServiceForTest(t, store, owners, &now)
			a, _ := replica.NewID("a")
			store.EXPECT().RecordCall(ctx, a, []byte("sid"), now, int64(1000), uint64(5)).DoAndReturn(func(context.Context, replica.ID, []byte, int64, int64, uint64) error {
				if slow == "record" {
					now += 1000
				}
				return nil
			})
			owners.EXPECT().ReadHeightOwner(ctx).DoAndReturn(func(context.Context) (watermark.Ownership, error) {
				if slow == "owner" {
					now += 1000
				}
				return watermark.Ownership{}, nil
			})
			store.EXPECT().ReadLease(ctx).DoAndReturn(func(context.Context) (watermarkrepo.Lease, bool, error) {
				if slow == "read" {
					now += 1000
				}
				return watermarkrepo.Lease{}, false, nil
			})

			got, err := s.AcquireOrRenewLease(ctx, leaseRequest())
			require.Equal(t, codes.Internal, status.Code(err))
			require.Nil(t, got)
		})
	}
	t.Run("clock overflow", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		now := int64(math.MaxInt64)
		s := newLeaseServiceForTest(t, NewMockLeaseStore(ctrl), NewMockHeightOwnerReader(ctrl), &now)
		_, err := s.AcquireOrRenewLease(context.Background(), leaseRequest())
		require.Equal(t, codes.Internal, status.Code(err))
	})
}

func TestConsensusSignRejectsSessionWithoutLease(t *testing.T) {
	ctx := context.Background()
	now := int64(10000)
	store := NewMockLeaseStore(gomock.NewController(t))
	service := newLeaseServiceForTest(t, store, NewMockHeightOwnerReader(gomock.NewController(t)), &now)
	store.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil)
	height, round := uint64(1), uint64(0)
	_, err := service.Sign(ctx, &signerv2.SignRequest{
		ReplicaName: "a", SessionId: []byte("sid"), Message: []byte("vote"),
		Metadata: &signerv2.SigningMetadata{Kind: signerv2.MessageKind_MESSAGE_KIND_PREVOTE, Height: &height, Round: &round},
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Equal(t, "not lease holder", status.Convert(err).Message())
}

func TestPhaseOneHoldFollowsReplicaAcrossConnections(t *testing.T) {
	now := int64(10000)
	ctrl := gomock.NewController(t)
	store := NewMockLeaseStore(ctrl)
	service := newLeaseServiceForTest(t, store, NewMockHeightOwnerReader(ctrl), &now)
	tracker := NewSigningConnectionStats()
	ctx := context.Background()
	store.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil)
	require.NoError(t, service.InitializeLease(ctx))
	a, err := replica.NewID("a")
	require.NoError(t, err)
	b, err := replica.NewID("b")
	require.NoError(t, err)
	oldConn := tracker.TagConn(ctx, nil)
	newConn := tracker.TagConn(ctx, nil)
	require.NoError(t, service.checkSigningLease(oldConn, a, nil))
	require.NoError(t, service.checkSigningLease(newConn, a, nil))
	tracker.HandleConn(oldConn, &stats.ConnEnd{})
	require.Equal(t, codes.PermissionDenied, status.Code(service.checkSigningLease(ctx, b, nil)))
	tracker.HandleConn(newConn, &stats.ConnEnd{})
	require.NoError(t, service.checkSigningLease(ctx, b, nil))
	now += 1000
	require.NoError(t, service.checkSigningLease(ctx, a, nil))
}

func TestAcquireOrRenewLeaseDuringPhaseOneHold(t *testing.T) {
	ctx := context.Background()
	now := int64(10000)
	ctrl := gomock.NewController(t)
	store := NewMockLeaseStore(ctrl)
	owners := NewMockHeightOwnerReader(ctrl)
	service := newLeaseServiceForTest(t, store, owners, &now)
	primary, err := replica.NewID("a")
	require.NoError(t, err)
	backup, err := replica.NewID("b")
	require.NoError(t, err)
	store.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil)
	require.NoError(t, service.checkSigningLease(ctx, primary, nil))

	primaryRequest := leaseRequest()
	store.EXPECT().RecordCall(ctx, primary, primaryRequest.GetSessionId(), now, int64(1000), primaryRequest.GetDecidedHeight()).Return(nil)
	owners.EXPECT().ReadHeightOwner(ctx).Return(watermark.Ownership{}, nil)
	store.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil)
	store.EXPECT().Grant(ctx, primary, primaryRequest.GetSessionId(), now, int64(1000)).Return(false, errors.New("grant write rejected"))
	_, err = service.AcquireOrRenewLease(ctx, primaryRequest)
	require.Equal(t, codes.Internal, status.Code(err))

	backupRequest := &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: backup.String(), SessionId: []byte("backup")}
	store.EXPECT().RecordCall(ctx, backup, backupRequest.GetSessionId(), now, int64(1000), uint64(0)).Return(nil)
	owners.EXPECT().ReadHeightOwner(ctx).Return(watermark.Ownership{}, nil)
	store.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil)
	response, err := service.AcquireOrRenewLease(ctx, backupRequest)
	require.NoError(t, err)
	require.False(t, response.GetGranted())
	require.Equal(t, signerv2.LeaseRefusal_LEASE_REFUSAL_HELD_BY_OTHER, response.GetRefusal())

	store.EXPECT().RecordCall(ctx, primary, primaryRequest.GetSessionId(), now, int64(1000), primaryRequest.GetDecidedHeight()).Return(nil)
	owners.EXPECT().ReadHeightOwner(ctx).Return(watermark.Ownership{}, nil)
	store.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil)
	store.EXPECT().Grant(ctx, primary, primaryRequest.GetSessionId(), now, int64(1000)).Return(true, nil)
	response, err = service.AcquireOrRenewLease(ctx, primaryRequest)
	require.NoError(t, err)
	require.True(t, response.GetGranted())
	require.Nil(t, service.lease.hold)
	require.NoError(t, service.checkSigningLease(ctx, primary, primaryRequest.GetSessionId()))
}

func TestConfirmedLeaseRetryEndsPhaseOneHold(t *testing.T) {
	for _, test := range []struct {
		name    string
		renewed bool
	}{
		{name: "renewal succeeds", renewed: true},
		{name: "read confirms lease"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			now := int64(10000)
			ctrl := gomock.NewController(t)
			store := NewMockLeaseStore(ctrl)
			owners := NewMockHeightOwnerReader(ctrl)
			service := newLeaseServiceForTest(t, store, owners, &now)
			primary, err := replica.NewID("a")
			require.NoError(t, err)
			backup, err := replica.NewID("b")
			require.NoError(t, err)
			primaryRequest := leaseRequest()
			sessionID := primaryRequest.GetSessionId()
			free := watermarkrepo.Lease{}

			signingCtx := NewSigningConnectionStats().TagConn(ctx, nil)
			store.EXPECT().ReadLease(signingCtx).Return(free, false, nil)
			require.NoError(t, service.checkSigningLease(signingCtx, primary, nil))
			store.EXPECT().RecordCall(ctx, primary, sessionID, now, int64(1000), primaryRequest.GetDecidedHeight()).Return(nil).Times(2)
			owners.EXPECT().ReadHeightOwner(ctx).Return(watermark.Ownership{}, nil).Times(3)
			store.EXPECT().ReadLease(ctx).Return(free, false, nil)
			store.EXPECT().Grant(ctx, primary, sessionID, now, int64(1000)).Return(false, context.DeadlineExceeded)
			_, err = service.AcquireOrRenewLease(ctx, primaryRequest)
			require.Equal(t, codes.Internal, status.Code(err))

			store.EXPECT().ReadLease(ctx).Return(ownedLease(now+1000), true, nil)
			store.EXPECT().Renew(ctx, primary, sessionID, now, int64(1000)).Return(test.renewed, nil)
			if !test.renewed {
				store.EXPECT().ReadLease(ctx).Return(ownedLease(now+1000), true, nil)
			}
			response, err := service.AcquireOrRenewLease(ctx, primaryRequest)
			require.NoError(t, err)
			require.True(t, response.GetGranted())

			store.EXPECT().Release(ctx, primary, sessionID).Return(true, nil)
			_, err = service.ReleaseLease(ctx, &signerv2.ReleaseLeaseRequest{ReplicaName: primary.String(), SessionId: sessionID})
			require.NoError(t, err)
			backupRequest := &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: backup.String(), SessionId: []byte("backup")}
			store.EXPECT().RecordCall(ctx, backup, backupRequest.GetSessionId(), now, int64(1000), uint64(0)).Return(nil)
			store.EXPECT().ReadLease(ctx).Return(free, false, nil)
			store.EXPECT().Grant(ctx, backup, backupRequest.GetSessionId(), now, int64(1000)).Return(true, nil)
			response, err = service.AcquireOrRenewLease(ctx, backupRequest)
			require.NoError(t, err)
			require.True(t, response.GetGranted())
		})
	}
}

func TestConsensusSignWithoutSessionRejectsRevokedReplica(t *testing.T) {
	ctx := context.Background()
	now := int64(10000)
	ctrl := gomock.NewController(t)
	store := NewMockLeaseStore(ctrl)
	service := newLeaseServiceForTest(t, store, NewMockHeightOwnerReader(ctrl), &now)
	store.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{RevokedName: "a", RevocationEndsAt: now + 1000}, true, nil)

	response, err := service.Sign(ctx, &signerv2.SignRequest{
		ReplicaName: "a",
		Message:     []byte("vote"),
		Metadata:    testMetadata(signerv2.MessageKind_MESSAGE_KIND_PREVOTE, 1),
	})
	require.Nil(t, response)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Equal(t, "not lease holder", status.Convert(err).Message())
	require.Nil(t, service.lease.hold)
}

func TestConsensusSignWithoutSessionRejectsAnotherReplicasActiveLease(t *testing.T) {
	ctx := context.Background()
	now := int64(10000)
	ctrl := gomock.NewController(t)
	store := NewMockLeaseStore(ctrl)
	service := newLeaseServiceForTest(t, store, NewMockHeightOwnerReader(ctrl), &now)
	store.EXPECT().ReadLease(ctx).Return(ownedLease(now+1000), true, nil)
	require.NoError(t, service.InitializeLease(ctx))

	response, err := service.Sign(ctx, &signerv2.SignRequest{
		ReplicaName: "b",
		Message:     []byte("vote"),
		Metadata:    testMetadata(signerv2.MessageKind_MESSAGE_KIND_PREVOTE, 1),
	})
	require.Nil(t, response)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Equal(t, "not lease holder", status.Convert(err).Message())
	require.Nil(t, service.lease.hold)
}

func TestConsensusSignRejectsExpiredLease(t *testing.T) {
	ctx := context.Background()
	now := int64(10000)
	ctrl := gomock.NewController(t)
	store := NewMockLeaseStore(ctrl)
	service := newLeaseServiceForTest(t, store, NewMockHeightOwnerReader(ctrl), &now)
	store.EXPECT().ReadLease(ctx).Return(ownedLease(now), true, nil)
	require.NoError(t, service.InitializeLease(ctx))

	_, err := service.Sign(ctx, &signerv2.SignRequest{
		ReplicaName: "a", SessionId: []byte("sid"), Message: []byte("vote"),
		Metadata: testMetadata(signerv2.MessageKind_MESSAGE_KIND_PREVOTE, 1),
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestUnconfirmedReleaseRetiresOnlyTheAffectedSession(t *testing.T) {
	for _, releaseCommitted := range []bool{false, true} {
		name := "old lease expires"
		if releaseCommitted {
			name = "release commits after timeout"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			now := int64(10000)
			ctrl := gomock.NewController(t)
			store := NewMockLeaseStore(ctrl)
			owners := NewMockHeightOwnerReader(ctrl)
			service := newLeaseServiceForTest(t, store, owners, &now)
			primary, err := replica.NewID("a")
			require.NoError(t, err)
			backup, err := replica.NewID("b")
			require.NoError(t, err)
			oldLease := ownedLease(now + 1000)
			store.EXPECT().ReadLease(ctx).Return(oldLease, true, nil)
			require.NoError(t, service.InitializeLease(ctx))
			require.NoError(t, service.checkSigningLease(ctx, primary, oldLease.SessionID))

			store.EXPECT().Release(ctx, primary, oldLease.SessionID).Return(false, context.DeadlineExceeded)
			_, err = service.ReleaseLease(ctx, &signerv2.ReleaseLeaseRequest{ReplicaName: primary.String(), SessionId: oldLease.SessionID})
			require.Equal(t, codes.Internal, status.Code(err))

			backupRequest := &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: backup.String(), SessionId: []byte("backup")}
			store.EXPECT().RecordCall(ctx, backup, backupRequest.GetSessionId(), now, int64(1000), uint64(0)).Return(nil)
			owners.EXPECT().ReadHeightOwner(ctx).Return(watermark.Ownership{}, nil)
			store.EXPECT().ReadLease(ctx).Return(oldLease, true, nil)
			response, err := service.AcquireOrRenewLease(ctx, backupRequest)
			require.NoError(t, err)
			require.Equal(t, signerv2.LeaseRefusal_LEASE_REFUSAL_HELD_BY_OTHER, response.GetRefusal())
			require.Equal(t, codes.PermissionDenied, status.Code(service.checkSigningLease(ctx, primary, oldLease.SessionID)))
			_, err = service.AcquireOrRenewLease(ctx, leaseRequest())
			require.Equal(t, codes.FailedPrecondition, status.Code(err))

			if releaseCommitted {
				store.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{}, false, nil)
			} else {
				now = oldLease.ExpiresAt
				store.EXPECT().ReadLease(ctx).Return(oldLease, true, nil)
			}
			store.EXPECT().RecordCall(ctx, backup, backupRequest.GetSessionId(), now, int64(1000), uint64(0)).Return(nil)
			owners.EXPECT().ReadHeightOwner(ctx).Return(watermark.Ownership{}, nil)
			store.EXPECT().Grant(ctx, backup, backupRequest.GetSessionId(), now, int64(1000)).Return(true, nil)
			response, err = service.AcquireOrRenewLease(ctx, backupRequest)
			require.NoError(t, err)
			require.True(t, response.GetGranted())
			require.NoError(t, service.checkSigningLease(ctx, backup, backupRequest.GetSessionId()))
			_, err = service.AcquireOrRenewLease(ctx, leaseRequest())
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
		})
	}
}

func TestConsensusSignDoesNotWaitForLeaseSessionWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ctrl := gomock.NewController(t)
	store := NewMockLeaseStore(ctrl)
	service := newLeaseServiceForTest(t, store, NewMockHeightOwnerReader(ctrl), new(int64))
	store.EXPECT().ReadLease(ctx).Return(ownedLease(2000), true, nil)
	require.NoError(t, service.InitializeLease(ctx))
	name, err := replica.NewID("a")
	require.NoError(t, err)

	started := make(chan struct{})
	finish := make(chan struct{})
	store.EXPECT().RecordCall(ctx, name, []byte("sid"), int64(0), int64(1000), uint64(5)).
		DoAndReturn(func(context.Context, replica.ID, []byte, int64, int64, uint64) error {
			close(started)
			<-finish
			return errors.New("session write failed")
		})
	leaseErr := make(chan error, 1)
	go func() {
		_, err := service.AcquireOrRenewLease(ctx, leaseRequest())
		leaseErr <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		close(finish)
		t.Fatal("lease request did not reach the session write")
	}
	signErr := make(chan error, 1)
	go func() { signErr <- service.checkSigningLease(ctx, name, []byte("sid")) }()
	var signingErr error
	select {
	case signingErr = <-signErr:
	case <-ctx.Done():
		signingErr = ctx.Err()
	}
	close(finish)
	require.Equal(t, codes.Internal, status.Code(<-leaseErr))
	require.NoError(t, signingErr)
}

func TestConsensusSignRejectsSessionWhenLeasesDisabled(t *testing.T) {
	service, _, _ := newTestService(t)
	_, err := service.Sign(context.Background(), &signerv2.SignRequest{
		ReplicaName: "a", SessionId: []byte("sid"), Message: []byte("vote"),
		Metadata: testMetadata(signerv2.MessageKind_MESSAGE_KIND_PREVOTE, 1),
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestSigningRefreshesLeaseAfterUnconfirmedRevocation(t *testing.T) {
	for name, revokeErr := range map[string]error{
		"condition failed":      nil,
		"write outcome unknown": errors.New("write outcome unknown"),
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			now := int64(10000)
			ctrl := gomock.NewController(t)
			store := NewMockLeaseStore(ctrl)
			service := newLeaseServiceForTest(t, store, NewMockHeightOwnerReader(ctrl), &now)
			replicaID, err := replica.NewID("a")
			require.NoError(t, err)
			gomock.InOrder(
				store.EXPECT().ReadLease(ctx).Return(ownedLease(11000), true, nil),
				store.EXPECT().Revoke(ctx, replicaID, now, int64(1000)).Return(false, revokeErr),
				store.EXPECT().ReadLease(ctx).Return(watermarkrepo.Lease{Holder: "b", SessionID: []byte("other"), ExpiresAt: 11000}, true, nil),
			)
			require.NoError(t, service.InitializeLease(ctx))
			require.NoError(t, service.checkSigningLease(ctx, replicaID, []byte("sid")))
			revoked, err := service.RevokeLease(ctx, replicaID, 1000)
			require.ErrorIs(t, err, revokeErr)
			require.False(t, revoked)
			require.Equal(t, codes.PermissionDenied, status.Code(service.checkSigningLease(ctx, replicaID, []byte("sid"))))
		})
	}
}

func TestSigningStopsWaitingWhenLeaseStateDeadlineExpires(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	service := newLeaseServiceForTest(t, NewMockLeaseStore(ctrl), NewMockHeightOwnerReader(ctrl), new(int64))
	require.NoError(t, service.lease.statePermit.Acquire(ctx, 1))
	t.Cleanup(func() { service.lease.statePermit.Release(1) })
	name, err := replica.NewID("a")
	require.NoError(t, err)
	waitCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	require.Equal(t, codes.DeadlineExceeded, status.Code(service.checkSigningLease(waitCtx, name, []byte("sid"))))
}
