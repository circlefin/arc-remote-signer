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

//go:build integration

package v2

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"math"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	watermarkrepo "github.com/circlefin/arc-remote-signer/internal/app/repository/watermark"
	"github.com/circlefin/arc-remote-signer/internal/common/replica"
	"github.com/circlefin/arc-remote-signer/internal/common/watermark"
	"github.com/circlefin/arc-remote-signer/proto/pb/signerv2"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newIntegrationLeaseService(t *testing.T, now *int64) (*Service, *watermarkrepo.LeaseRepository, *watermarkrepo.Repository) {
	t.Helper()
	ctx := context.Background()
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-east-1"), awsconfig.WithBaseEndpoint("http://localhost:4566"), awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("test", "test", "")))
	require.NoError(t, err)
	key := make([]byte, 32)
	_, err = rand.Read(key)
	require.NoError(t, err)
	t.Cleanup(func() {
		client := dynamodb.NewFromConfig(cfg)
		for _, namespace := range []string{"state", "lease", "session#a", "session#b"} {
			_, err := client.DeleteItem(ctx, &dynamodb.DeleteItemInput{TableName: aws.String(watermarkrepo.TableName), Key: map[string]types.AttributeValue{"validator_id": &types.AttributeValueMemberS{Value: hex.EncodeToString(key)}, "namespace": &types.AttributeValueMemberS{Value: namespace}}})
			if err != nil {
				t.Errorf("clean up %s: %v", namespace, err)
			}
		}
	})
	store, err := watermarkrepo.NewLeaseRepository(cfg, watermarkrepo.TableName, key)
	require.NoError(t, err)
	reader, err := watermarkrepo.New(cfg, watermarkrepo.TableName, key)
	require.NoError(t, err)
	writer, err := watermarkrepo.New(cfg, watermarkrepo.TableName, key)
	require.NoError(t, err)
	return newLeaseServiceForTest(t, store, reader, now), store, writer
}
func acquireIntegrationLease(t *testing.T, s *Service, name, sid string) *signerv2.AcquireOrRenewLeaseResponse {
	t.Helper()
	got, err := s.AcquireOrRenewLease(context.Background(), &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: name, SessionId: []byte(sid), DecidedHeight: 5})
	require.NoError(t, err)
	require.Equal(t, uint64(1000), got.TtlMs)
	return got
}
func TestIntegrationCrashRestartWaitsOneLeaseTTL(t *testing.T) {
	now := int64(10000)
	s, store, _ := newIntegrationLeaseService(t, &now)
	require.True(t, acquireIntegrationLease(t, s, "a", "old").Granted)
	refusal := acquireIntegrationLease(t, s, "a", "new")
	require.Equal(t, signerv2.LeaseRefusal_LEASE_REFUSAL_DUPLICATE_NAME, refusal.Refusal)
	require.Nil(t, refusal.HeightOwner)
	a, err := replica.NewID("a")
	require.NoError(t, err)
	session, _, err := store.ReadSession(context.Background(), a)
	require.NoError(t, err)
	require.Equal(t, []byte("old"), session.SessionID)
	now = 11000
	require.True(t, acquireIntegrationLease(t, s, "a", "new").Granted)
}
func TestIntegrationLeaseServiceRevocationBeforeOtherHolder(t *testing.T) {
	now := int64(10000)
	s, store, _ := newIntegrationLeaseService(t, &now)
	require.True(t, acquireIntegrationLease(t, s, "a", "a").Granted)
	a, err := replica.NewID("a")
	require.NoError(t, err)
	ok, err := store.Revoke(context.Background(), a, now, 500)
	require.NoError(t, err)
	require.True(t, ok)
	now++
	require.True(t, acquireIntegrationLease(t, s, "b", "b").Granted)
	now++
	refusal := acquireIntegrationLease(t, s, "a", "a")
	require.Equal(t, signerv2.LeaseRefusal_LEASE_REFUSAL_REVOKED, refusal.Refusal)
	require.Equal(t, uint64(498), refusal.GetRetryAfterMs())
}
func TestIntegrationLeaseServiceReadsFreshHeightOwner(t *testing.T) {
	now := int64(10000)
	s, _, writer := newIntegrationLeaseService(t, &now)
	response := acquireIntegrationLease(t, s, "a", "a")
	require.True(t, response.Granted)
	require.Nil(t, response.HeightOwner)
	a, err := replica.NewID("a")
	require.NoError(t, err)
	for _, height := range []uint64{20, 30} {
		_, err := writer.CompareAndAdvance(context.Background(), watermark.NamespacePrevotes, watermark.Watermark{Tuple: watermark.Tuple{Height: height, Round: 0, Rank: watermark.RankFirst}, MessageHash: watermark.HashMessage([]byte("vote"))}, a)
		require.NoError(t, err)
		response = acquireIntegrationLease(t, s, "a", "different-session")
		require.Equal(t, signerv2.LeaseRefusal_LEASE_REFUSAL_DUPLICATE_NAME, response.Refusal)
		require.Equal(t, &signerv2.HeightOwner{Height: height, ReplicaName: "a"}, response.HeightOwner)
	}
}

func TestIntegrationLeaseServiceAcceptsFullDecidedHeightRange(t *testing.T) {
	now := int64(10000)
	s, store, _ := newIntegrationLeaseService(t, &now)
	req := leaseRequest()
	req.DecidedHeight = math.MaxUint64
	response, err := s.AcquireOrRenewLease(context.Background(), req)
	require.NoError(t, err)
	require.True(t, response.Granted)
	a, err := replica.NewID("a")
	require.NoError(t, err)
	session, exists, err := store.ReadSession(context.Background(), a)
	require.NoError(t, err)
	require.True(t, exists)
	require.Equal(t, uint64(math.MaxUint64), session.DecidedHeight)
}

func TestIntegrationConcurrentAcquireGrantsOneLease(t *testing.T) {
	now := int64(10000)
	service, store, _ := newIntegrationLeaseService(t, &now)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	type acquireResult struct {
		name     string
		response *signerv2.AcquireOrRenewLeaseResponse
		err      error
	}
	ready := make(chan struct{}, 2)
	start := make(chan struct{})
	results := make(chan acquireResult, 2)
	for _, name := range []string{"a", "b"} {
		go func() {
			ready <- struct{}{}
			<-start
			response, err := service.AcquireOrRenewLease(ctx, &signerv2.AcquireOrRenewLeaseRequest{
				ReplicaName: name, SessionId: []byte(name), DecidedHeight: 5,
			})
			results <- acquireResult{name: name, response: response, err: err}
		}()
	}
	<-ready
	<-ready
	close(start)

	var grantedNames []string
	var refusals []signerv2.LeaseRefusal
	for range 2 {
		result := <-results
		require.NoError(t, result.err, "acquire for %s", result.name)
		if result.response.GetGranted() {
			grantedNames = append(grantedNames, result.name)
		} else {
			refusals = append(refusals, result.response.GetRefusal())
		}
	}
	require.Len(t, grantedNames, 1)
	require.Equal(t, []signerv2.LeaseRefusal{signerv2.LeaseRefusal_LEASE_REFUSAL_HELD_BY_OTHER}, refusals)
	lease, exists, err := store.ReadLease(ctx)
	require.NoError(t, err)
	require.True(t, exists)
	require.Equal(t, grantedNames[0], lease.Holder)
	require.Equal(t, []byte(grantedNames[0]), lease.SessionID)
}

type gatedHeightOwner struct {
	HeightOwnerReader
	reached chan struct{}
	resume  chan struct{}
}

func (g gatedHeightOwner) ReadHeightOwner(ctx context.Context) (watermark.Ownership, error) {
	close(g.reached)
	select {
	case <-g.resume:
		return g.HeightOwnerReader.ReadHeightOwner(ctx)
	case <-ctx.Done():
		return watermark.Ownership{}, ctx.Err()
	}
}

func TestIntegrationReleaseWaitsForInFlightRenewal(t *testing.T) {
	now := int64(10000)
	service, store, _ := newIntegrationLeaseService(t, &now)
	require.True(t, acquireIntegrationLease(t, service, "a", "old").GetGranted())

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	gate := gatedHeightOwner{HeightOwnerReader: service.lease.heightOwner, reached: make(chan struct{}), resume: make(chan struct{})}
	service.lease.heightOwner = gate
	oldSession := &signerv2.ReleaseLeaseRequest{ReplicaName: "a", SessionId: []byte("old")}
	renewed := make(chan error, 1)
	go func() {
		_, err := service.AcquireOrRenewLease(ctx, &signerv2.AcquireOrRenewLeaseRequest{
			ReplicaName: oldSession.ReplicaName, SessionId: oldSession.SessionId,
		})
		renewed <- err
	}()
	select {
	case <-gate.reached:
	case <-ctx.Done():
		t.Fatal("renewal did not reach the height owner read")
	}

	waitCtx, stopWaiting := context.WithTimeout(ctx, 200*time.Millisecond)
	defer stopWaiting()
	_, err := service.ReleaseLease(waitCtx, oldSession)
	require.Equal(t, codes.DeadlineExceeded, status.Code(err))
	lease, _, err := store.ReadLease(ctx)
	require.NoError(t, err)
	require.Equal(t, []byte("old"), lease.SessionID)

	close(gate.resume)
	require.NoError(t, <-renewed)
	_, err = service.ReleaseLease(ctx, oldSession)
	require.NoError(t, err)
	service.lease.heightOwner = gate.HeightOwnerReader
	require.True(t, acquireIntegrationLease(t, service, "a", "new").GetGranted())
}

type leaseHeightOwnerFunc func(context.Context) (watermark.Ownership, error)

func (f leaseHeightOwnerFunc) ReadHeightOwner(ctx context.Context) (watermark.Ownership, error) {
	return f(ctx)
}

type delayedLeaseGrant struct {
	LeaseStore
	afterWrite func()
}

func (g delayedLeaseGrant) Grant(ctx context.Context, name replica.ID, session []byte, now, ttl int64) (bool, error) {
	granted, err := g.LeaseStore.Grant(ctx, name, session, now, ttl)
	g.afterWrite()
	return granted, err
}

func TestIntegrationLateGrantExpiresAtAdmissionDeadline(t *testing.T) {
	now := int64(10000)
	service, store, _ := newIntegrationLeaseService(t, &now)
	service.lease.heightOwner = leaseHeightOwnerFunc(func(context.Context) (watermark.Ownership, error) {
		now += 900
		return watermark.Ownership{}, nil
	})
	service.lease.store = delayedLeaseGrant{LeaseStore: store, afterWrite: func() { now += 100 }}

	response, err := service.AcquireOrRenewLease(t.Context(), leaseRequest())
	require.Equal(t, codes.Internal, status.Code(err))
	require.Nil(t, response)
	lease, _, err := store.ReadLease(t.Context())
	require.NoError(t, err)
	require.Equal(t, int64(11000), lease.ExpiresAt)

	service.lease.store = store
	require.True(t, acquireIntegrationLease(t, service, "b", "replacement").GetGranted())
}

func TestIntegrationOlderRenewalPreservesLaterExpiry(t *testing.T) {
	now := int64(10500)
	service, store, _ := newIntegrationLeaseService(t, &now)
	require.True(t, acquireIntegrationLease(t, service, "a", "sid").GetGranted())

	// Process a renewal admitted before the grant that is already stored.
	now = 10000
	require.True(t, acquireIntegrationLease(t, service, "a", "sid").GetGranted())

	lease, _, err := store.ReadLease(t.Context())
	require.NoError(t, err)
	require.Equal(t, int64(11500), lease.ExpiresAt)
}
