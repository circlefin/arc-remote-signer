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

package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	signerv1 "github.com/circlefin/arc-remote-signer/internal/app/service/signer/v1"
	signerv2 "github.com/circlefin/arc-remote-signer/internal/app/service/signer/v2"
	"github.com/circlefin/arc-remote-signer/internal/common/config"
	"github.com/circlefin/arc-remote-signer/internal/common/watermark"
	"github.com/circlefin/arc-remote-signer/proto/pb"
	signerv2pb "github.com/circlefin/arc-remote-signer/proto/pb/signerv2"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestLeaseConfigEnvironmentOverridesWithoutYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}\n"), 0600))
	t.Setenv("APP_SERVICE_LEASE_ENABLED", "true")
	t.Setenv("APP_SERVICE_LEASE_TTLMS", "1200")
	t.Setenv("APP_SERVICE_LEASE_PERMITTEDREPLICANAMES", "replica-a,replica-b")
	cfg := NewConfig()
	config.LoadConfig(cfg, path)
	require.True(t, cfg.Service.Lease.IsEnabled())
	require.Equal(t, int64(1200), cfg.Service.Lease.TTLMS)
	require.Equal(t, []string{"replica-a", "replica-b"}, cfg.Service.Lease.PermittedReplicaNames)
	require.NoError(t, cfg.Service.Lease.Validate())
}
func TestNewSignerV2ServiceKeepsLeasesDisabledWithStagedSettings(t *testing.T) {
	ctrl := gomock.NewController(t)
	advancer := watermark.NewMockOwnedAdvancer(ctrl)
	repo := testSignerWatermarkRepository{OwnedAdvancer: advancer}
	base := signerv2.NewMockBaseSigner(ctrl)
	leaseConfig := &signerv2.LeaseConfig{TTLMS: 1000, PermittedReplicaNames: []string{"a"}}
	service, err := newSignerV2Service(base, aws.Config{Region: "us-east-1"}, []byte("validator"), "watermarks", func(aws.Config, string, []byte) (signerWatermarkRepository, error) { return repo, nil }, leaseConfig)
	require.NoError(t, err)

	_, err = service.AcquireOrRenewLease(context.Background(), &signerv2pb.AcquireOrRenewLeaseRequest{ReplicaName: "unknown", SessionId: []byte("sid")})
	require.Equal(t, codes.Unimplemented, status.Code(err))
	_, err = service.ReleaseLease(context.Background(), &signerv2pb.ReleaseLeaseRequest{ReplicaName: "a", SessionId: []byte("sid")})
	require.Equal(t, codes.Unimplemented, status.Code(err))

	height, round := uint64(1), uint64(0)
	message := []byte("vote")
	metadata := &signerv2pb.SigningMetadata{
		Kind: signerv2pb.MessageKind_MESSAGE_KIND_PREVOTE, Height: &height, Round: &round,
	}
	advancer.EXPECT().CompareAndAdvance(gomock.Any(), watermark.NamespacePrevotes, gomock.Any(), gomock.Any()).Return(watermark.OutcomeAdvanced, nil)
	signature := []byte("signature")
	base.EXPECT().SignEnclave(gomock.Any(), &pb.SignMessageRequest{Message: message, Metadata: metadata}).Return(&pb.SignMessageResponse{Signature: signature}, nil)
	response, err := service.Sign(context.Background(), &signerv2pb.SignRequest{Message: message, Metadata: metadata, ReplicaName: "a"})
	require.NoError(t, err)
	require.Equal(t, signature, response.GetSignature())
}

func TestRunRejectsInvalidLeaseConfigBeforeInitialization(t *testing.T) {
	cfg := NewConfig()
	cfg.Service.Lease = &signerv2.LeaseConfig{Enabled: true, TTLMS: 1000}
	require.PanicsWithError(t, "configure leases: lease permittedReplicaNames is required", func() { Run(cfg) })
}
func TestNewSignerV2ServiceConfiguresLeases(t *testing.T) {
	ctrl := gomock.NewController(t)
	repo := testSignerWatermarkRepository{OwnedAdvancer: watermark.NewMockOwnedAdvancer(ctrl)}
	service, err := newSignerV2Service(&signerv1.Service{}, aws.Config{Region: "us-east-1"}, []byte("validator"), "watermarks", func(aws.Config, string, []byte) (signerWatermarkRepository, error) { return repo, nil }, &signerv2.LeaseConfig{Enabled: true, TTLMS: 1000, PermittedReplicaNames: []string{"a"}})
	require.NoError(t, err)
	_, err = service.AcquireOrRenewLease(context.Background(), &signerv2pb.AcquireOrRenewLeaseRequest{ReplicaName: "unknown", SessionId: []byte("sid")})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
}
func TestNewSignerV2ServiceRejectsPartialLeaseConfigBeforeRepository(t *testing.T) {
	called := false
	_, err := newSignerV2Service(&signerv1.Service{}, aws.Config{}, nil, "watermarks", func(aws.Config, string, []byte) (signerWatermarkRepository, error) { called = true; return nil, nil }, &signerv2.LeaseConfig{Enabled: true, PermittedReplicaNames: []string{"a"}})
	require.Error(t, err)
	require.False(t, called)
}
