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

package public

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	watermarkrepo "github.com/circlefin/arc-remote-signer/internal/app/repository/watermark"
	signerservice "github.com/circlefin/arc-remote-signer/internal/app/service/signer/v2"
	grpcServer "github.com/circlefin/arc-remote-signer/internal/common/grpc/server"
	"github.com/circlefin/arc-remote-signer/internal/common/replica"
	"github.com/circlefin/arc-remote-signer/internal/common/watermark"
	"github.com/circlefin/arc-remote-signer/proto/pb"
	"github.com/circlefin/arc-remote-signer/proto/pb/signerv2"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestIntegrationLeaseRPC(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-east-1"), awsconfig.WithBaseEndpoint("http://localhost:4566"), awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("test", "test", "")))
	require.NoError(t, err)
	key := make([]byte, 32)
	_, err = rand.Read(key)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		client := dynamodb.NewFromConfig(cfg)
		for _, namespace := range []string{"state", "lease", "session#a", "session#b"} {
			_, deleteErr := client.DeleteItem(cleanupCtx, &dynamodb.DeleteItemInput{TableName: aws.String(watermarkrepo.TableName), Key: map[string]types.AttributeValue{
				"validator_id": &types.AttributeValueMemberS{Value: hex.EncodeToString(key)},
				"namespace":    &types.AttributeValueMemberS{Value: namespace},
			}})
			if deleteErr != nil {
				t.Errorf("delete test item %s: %v", namespace, deleteErr)
			}
		}
	})
	repository, err := watermarkrepo.New(cfg, watermarkrepo.TableName, key)
	require.NoError(t, err)
	store, err := watermarkrepo.NewLeaseRepository(cfg, watermarkrepo.TableName, key)
	require.NoError(t, err)
	a, err := replica.NewID("a")
	require.NoError(t, err)
	_, err = repository.CompareAndAdvance(ctx, watermark.NamespacePrevotes, watermark.Watermark{Tuple: watermark.Tuple{Height: 1, Rank: watermark.RankFirst}, MessageHash: watermark.HashMessage([]byte("vote"))}, a)
	require.NoError(t, err)

	for _, configured := range []bool{false, true} {
		name := "unconfigured"
		if configured {
			name = "configured"
		}
		t.Run(name, func(t *testing.T) {
			var deps *signerservice.LeaseDependencies
			if configured {
				deps = &signerservice.LeaseDependencies{Config: &signerservice.LeaseConfig{Enabled: true, TTLMS: 30_000, PermittedReplicaNames: []string{"a", "b"}}, Store: store, HeightOwner: repository}
			}
			base := signerservice.NewMockBaseSigner(gomock.NewController(t))
			service, err := signerservice.New(base, repository, deps)
			require.NoError(t, err)
			tlsConfig, clientCredentials := leaseTestTLS(t, true)
			params := newCreateServerParams(nil)
			params.SignerV2Svc = service
			runnable, err := New(&grpcServer.Config{Host: "127.0.0.1", TLS: tlsConfig}, params)
			require.NoError(t, err)
			server := runnable.(*grpcServer.RunnableImpl)
			require.NoError(t, server.Run())
			t.Cleanup(func() {
				if err := server.Shutdown(context.Background()); err != nil {
					t.Errorf("shut down test server: %v", err)
				}
			})
			conn, err := grpc.NewClient(server.Addr().String(), grpc.WithTransportCredentials(clientCredentials))
			require.NoError(t, err)
			t.Cleanup(func() {
				if err := conn.Close(); err != nil {
					t.Errorf("close test connection: %v", err)
				}
			})
			client := signerv2.NewSignerServiceClient(conn)
			var signRequest *signerv2.SignRequest
			signature := []byte("signature")
			if configured {
				height, round := uint64(1), uint64(0)
				signRequest = &signerv2.SignRequest{
					ReplicaName: "a", Message: []byte("vote"),
					Metadata: &signerv2.SigningMetadata{Kind: signerv2.MessageKind_MESSAGE_KIND_PREVOTE, Height: &height, Round: &round},
				}
				signingConn, err := grpc.NewClient(server.Addr().String(), grpc.WithTransportCredentials(clientCredentials))
				require.NoError(t, err)
				t.Cleanup(func() { _ = signingConn.Close() })
				base.EXPECT().SignEnclave(gomock.Any(), gomock.Any()).Return(&pb.SignMessageResponse{Signature: signature}, nil)
				signed, err := signerv2.NewSignerServiceClient(signingConn).Sign(ctx, signRequest)
				require.NoError(t, err)
				require.Equal(t, signature, signed.GetSignature())
				backupRequest := &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "b", SessionId: []byte("backup")}
				backup, err := client.AcquireOrRenewLease(ctx, backupRequest)
				require.NoError(t, err)
				require.Equal(t, signerv2.LeaseRefusal_LEASE_REFUSAL_HELD_BY_OTHER, backup.GetRefusal())

				require.NoError(t, signingConn.Close())
				// The server observes the close asynchronously, well before the 30s hold TTL.
				require.EventuallyWithT(t, func(check *assert.CollectT) {
					backup, err := client.AcquireOrRenewLease(ctx, backupRequest)
					if err != nil || !backup.GetGranted() {
						check.Errorf("backup has no lease after closing the signing connection: response %v, error %v", backup, err)
					}
				}, 5*time.Second, 20*time.Millisecond)
				_, err = client.ReleaseLease(ctx, &signerv2.ReleaseLeaseRequest{ReplicaName: backupRequest.GetReplicaName(), SessionId: backupRequest.GetSessionId()})
				require.NoError(t, err)

				base.EXPECT().SignEnclave(gomock.Any(), gomock.Any()).Return(&pb.SignMessageResponse{Signature: signature}, nil)
				signed, err = client.Sign(ctx, signRequest)
				require.NoError(t, err)
				require.Equal(t, signature, signed.GetSignature())
			}
			request := &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "a", SessionId: []byte("old"), DecidedHeight: 1}
			response, err := client.AcquireOrRenewLease(ctx, request)
			if !configured {
				require.Equal(t, codes.Unimplemented, status.Code(err))
				height, round := uint64(1), uint64(0)
				vote := &signerv2.SignRequest{
					ReplicaName: "a", Message: []byte("vote"),
					Metadata: &signerv2.SigningMetadata{Kind: signerv2.MessageKind_MESSAGE_KIND_PREVOTE, Height: &height, Round: &round},
				}
				signature := []byte("phase-1-signature")
				wantEnclaveRequest := &pb.SignMessageRequest{Message: vote.Message, Metadata: vote.Metadata}
				base.EXPECT().SignEnclave(gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, request *pb.SignMessageRequest) (*pb.SignMessageResponse, error) {
						if !proto.Equal(wantEnclaveRequest, request) {
							t.Errorf("unexpected enclave request: %v", request)
						}
						return &pb.SignMessageResponse{Signature: signature}, nil
					})
				signed, signErr := client.Sign(ctx, vote)
				require.NoError(t, signErr)
				require.Equal(t, signature, signed.GetSignature())

				vote.Message = []byte("conflicting vote")
				_, signErr = client.Sign(ctx, vote)
				require.Equal(t, codes.FailedPrecondition, status.Code(signErr))
				_, releaseErr := client.ReleaseLease(ctx, &signerv2.ReleaseLeaseRequest{ReplicaName: "a", SessionId: []byte("old")})
				require.Equal(t, codes.Unimplemented, status.Code(releaseErr))
				_, exists, readErr := store.ReadLease(ctx)
				require.NoError(t, readErr)
				require.False(t, exists)
				return
			}
			require.NoError(t, err)
			require.True(t, response.Granted)
			require.Equal(t, uint64(30_000), response.TtlMs)
			require.Equal(t, &signerv2.HeightOwner{Height: 1, ReplicaName: "a"}, response.HeightOwner)
			_, err = client.Sign(ctx, signRequest)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			signRequest.SessionId = []byte("wrong")
			_, err = client.Sign(ctx, signRequest)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			base.EXPECT().SignEnclave(gomock.Any(), gomock.Any()).Return(&pb.SignMessageResponse{Signature: signature}, nil)
			proof, err := client.Sign(ctx, &signerv2.SignRequest{
				ReplicaName: "b", Message: []byte("proof"),
				Metadata: &signerv2.SigningMetadata{Kind: signerv2.MessageKind_MESSAGE_KIND_VALIDATOR_PROOF},
			})
			require.NoError(t, err)
			require.Equal(t, signature, proof.GetSignature())

			signRequest.SessionId = request.GetSessionId()
			base.EXPECT().SignEnclave(gomock.Any(), gomock.Any()).Return(&pb.SignMessageResponse{Signature: signature}, nil)
			signed, err := client.Sign(ctx, signRequest)
			require.NoError(t, err)
			require.Equal(t, signature, signed.GetSignature())

			renewed, err := client.AcquireOrRenewLease(ctx, request)
			require.NoError(t, err)
			require.True(t, renewed.Granted)
			backup, err := client.AcquireOrRenewLease(ctx, &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "b", SessionId: []byte("backup")})
			require.NoError(t, err)
			require.Equal(t, signerv2.LeaseRefusal_LEASE_REFUSAL_HELD_BY_OTHER, backup.Refusal)
			request.SessionId = []byte("new")
			duplicate, err := client.AcquireOrRenewLease(ctx, request)
			require.NoError(t, err)
			require.Equal(t, signerv2.LeaseRefusal_LEASE_REFUSAL_DUPLICATE_NAME, duplicate.Refusal)
			_, err = client.ReleaseLease(ctx, &signerv2.ReleaseLeaseRequest{ReplicaName: "a", SessionId: []byte("old")})
			require.NoError(t, err)
			restarted, err := client.AcquireOrRenewLease(ctx, request)
			require.NoError(t, err)
			require.True(t, restarted.Granted)
			_, err = client.ReleaseLease(ctx, &signerv2.ReleaseLeaseRequest{ReplicaName: "a", SessionId: []byte("old")})
			require.NoError(t, err)
			lease, exists, err := store.ReadLease(ctx)
			require.NoError(t, err)
			require.True(t, exists)
			require.Equal(t, []byte("new"), lease.SessionID)
			signRequest.SessionId = []byte("new")
			base.EXPECT().SignEnclave(gomock.Any(), gomock.Any()).Return(&pb.SignMessageResponse{Signature: signature}, nil)
			_, err = client.Sign(ctx, signRequest)
			require.NoError(t, err)
			revoked, err := service.RevokeLease(ctx, a, 60000)
			require.NoError(t, err)
			require.True(t, revoked)
			_, err = client.Sign(ctx, signRequest)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}
