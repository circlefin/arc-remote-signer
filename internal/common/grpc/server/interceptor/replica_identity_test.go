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

package interceptor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/circlefin/arc-remote-signer/internal/common/replica"
	"github.com/circlefin/arc-remote-signer/proto/pb/signerv2"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	testSignMethod  = "/arc.signer.v2.SignerService/Sign"
	testReplicaName = "spiffe://circle/validators/validator-01/replicas/a"
)

func TestWithReplicaIdentity_AddsRequestNameToContext(t *testing.T) {
	got, handlerCalled, err := invokeReplicaIdentityInterceptor(
		context.Background(), testSignMethod, false,
		&signerv2.SignRequest{ReplicaName: "validator-01-a"},
	)

	require.NoError(t, err)
	require.True(t, handlerCalled)
	require.Equal(t, "validator-01-a", got.String())
}

func TestWithReplicaIdentity_ContinuesWhenCertificateNameCheckFails(t *testing.T) {
	tests := map[string]context.Context{
		"missing peer":    context.Background(),
		"missing URI SAN": verifiedPeerContext(t, certificateWithURIs(t, 1)),
		"multiple URI SANs": verifiedPeerContext(t, certificateWithURIs(
			t, 1, testReplicaName, "spiffe://circle/validators/validator-01/replicas/b",
		)),
		"different URI SAN": verifiedPeerContext(t, certificateWithURIs(
			t, 1, "spiffe://circle/validators/validator-01/replicas/b",
		)),
	}

	for name, ctx := range tests {
		t.Run(name, func(t *testing.T) {
			got, handlerCalled, err := invokeReplicaIdentityInterceptor(
				ctx, testSignMethod, true,
				&signerv2.SignRequest{ReplicaName: testReplicaName},
			)

			require.NoError(t, err)
			require.True(t, handlerCalled)
			require.Equal(t, testReplicaName, got.String())
		})
	}
}

func TestCertificateNameStatus(t *testing.T) {
	tests := map[string]struct {
		ctx  context.Context
		want certificateNameStatus
	}{
		"matching URI SAN": {
			ctx:  verifiedPeerContext(t, certificateWithURIs(t, 1, testReplicaName)),
			want: certificateNameMatch,
		},
		"rotated certificate": {
			ctx:  verifiedPeerContext(t, certificateWithURIs(t, 2, testReplicaName)),
			want: certificateNameMatch,
		},
		"missing peer": {ctx: context.Background(), want: certificateNameMissing},
		"non-TLS peer": {
			ctx:  peer.NewContext(context.Background(), &peer.Peer{}),
			want: certificateNameMissing,
		},
		"unverified certificate": {
			ctx: peer.NewContext(context.Background(), &peer.Peer{
				AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
					PeerCertificates: []*x509.Certificate{certificateWithURIs(t, 1, testReplicaName)},
				}},
			}),
			want: certificateNameMissing,
		},
		"missing URI SAN": {
			ctx:  verifiedPeerContext(t, certificateWithURIs(t, 1)),
			want: certificateNameMissing,
		},
		"relative URI SAN": {
			ctx: verifiedPeerContext(t, &x509.Certificate{
				SerialNumber: big.NewInt(1),
				URIs:         []*url.URL{{Path: "/validators/validator-01/replicas/a"}},
			}),
			want: certificateNameMissing,
		},
		"multiple URI SANs": {
			ctx: verifiedPeerContext(t, certificateWithURIs(
				t, 1, testReplicaName, "spiffe://circle/validators/validator-01/replicas/b",
			)),
			want: certificateNameAmbiguous,
		},
		"different URI SAN": {
			ctx: verifiedPeerContext(t, certificateWithURIs(
				t, 1, "spiffe://circle/validators/validator-01/replicas/b",
			)),
			want: certificateNameMismatch,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tt.want, certificateNameStatusFromPeer(tt.ctx, testReplicaName))
		})
	}
}

func TestWithReplicaIdentity_RejectsInvalidRequestName(t *testing.T) {
	_, handlerCalled, err := invokeReplicaIdentityInterceptor(
		context.Background(), testSignMethod, false,
		&signerv2.SignRequest{ReplicaName: "validator 01"},
	)

	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Equal(t, "invalid replica name", status.Convert(err).Message())
	require.False(t, handlerCalled)
}

func TestWithReplicaIdentity_BypassesOtherMethods(t *testing.T) {
	got, handlerCalled, err := invokeReplicaIdentityInterceptor(
		context.Background(), "/arc.signer.v2.SignerService/PublicKey", true, nil,
	)

	require.NoError(t, err)
	require.True(t, handlerCalled)
	require.Empty(t, got)
}

func invokeReplicaIdentityInterceptor(
	ctx context.Context,
	method string,
	checkCertificate bool,
	req interface{},
) (replica.ID, bool, error) {
	var got replica.ID
	handlerCalled := false
	interceptor := WithReplicaIdentity([]string{testSignMethod}, checkCertificate)
	_, err := interceptor(
		ctx, req, &grpc.UnaryServerInfo{FullMethod: method},
		func(ctx context.Context, _ interface{}) (interface{}, error) {
			handlerCalled = true
			got, _ = replica.FromContext(ctx)
			return nil, nil
		},
	)
	return got, handlerCalled, err
}

func verifiedPeerContext(t *testing.T, certificate *x509.Certificate) context.Context {
	t.Helper()
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{certificate}},
		}},
	})
}

func certificateWithURIs(t *testing.T, serial int64, rawURIs ...string) *x509.Certificate {
	t.Helper()

	certificate := &x509.Certificate{SerialNumber: big.NewInt(serial)}
	for _, rawURI := range rawURIs {
		uri, err := url.Parse(rawURI)
		require.NoError(t, err)
		certificate.URIs = append(certificate.URIs, uri)
	}
	return certificate
}

func TestWithReplicaIdentity_LogsSANMismatch(t *testing.T) {
	const childEnv = "TEST_REPLICA_IDENTITY_SAN_WARNING_CHILD"
	if os.Getenv(childEnv) == "1" {
		checkSANMismatchRequests(t)
		return
	}

	// Start the test binary again to capture the actual logger's stdout.
	cmd := exec.CommandContext(t.Context(), os.Args[0],
		"-test.run=^TestWithReplicaIdentity_LogsSANMismatch$", "-test.timeout=10s")
	cmd.Env = append(cmd.Environ(), childEnv+"=1")
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)

	var warnedNames []string
	for line := range strings.SplitSeq(string(output), "\n") {
		var record struct {
			Logger      string `json:"logger"`
			Level       string `json:"level"`
			ReplicaName string `json:"replica_name"`
			NameStatus  string `json:"certificate_name_status"`
		}
		if json.Unmarshal([]byte(line), &record) != nil || record.Logger != "common.grpc.replica_identity" {
			continue
		}
		require.Equal(t, "WARN", record.Level)
		require.Equal(t, "mismatch", record.NameStatus)
		warnedNames = append(warnedNames, record.ReplicaName)
	}
	require.ElementsMatch(t, []string{"sign-replica", "acquire-replica", "release-replica"}, warnedNames, "%s", output)
}

func checkSANMismatchRequests(t *testing.T) {
	t.Helper()
	methods := []string{
		signerv2.SignerService_Sign_FullMethodName,
		signerv2.SignerService_AcquireOrRenewLease_FullMethodName,
		signerv2.SignerService_ReleaseLease_FullMethodName,
	}
	tests := map[string]struct {
		method      string
		request     any
		replicaName string
	}{
		"sign": {
			method: methods[0], request: &signerv2.SignRequest{ReplicaName: "sign-replica"},
			replicaName: "sign-replica",
		},
		"acquire": {
			method: methods[1], request: &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "acquire-replica"},
			replicaName: "acquire-replica",
		},
		"release": {
			method: methods[2], request: &signerv2.ReleaseLeaseRequest{ReplicaName: "release-replica"},
			replicaName: "release-replica",
		},
		"matching san": {
			method: methods[0], request: &signerv2.SignRequest{ReplicaName: "spiffe://different"},
			replicaName: "spiffe://different",
		},
	}
	ctx := verifiedPeerContext(t, certificateWithURIs(t, 1, "spiffe://different"))
	interceptor := WithReplicaIdentity(methods, true)
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			called := false
			_, err := interceptor(ctx, tt.request, &grpc.UnaryServerInfo{FullMethod: tt.method}, func(ctx context.Context, _ any) (any, error) {
				called = true
				got, ok := replica.FromContext(ctx)
				require.True(t, ok)
				require.Equal(t, tt.replicaName, got.String())
				return nil, nil
			})
			require.NoError(t, err)
			require.True(t, called)
		})
	}
}

func TestWithReplicaIdentity_LeaseMethodsRejectInvalidReplicaName(t *testing.T) {
	tests := map[string]struct {
		method  string
		request interface{}
	}{
		"acquire with empty name": {
			method:  signerv2.SignerService_AcquireOrRenewLease_FullMethodName,
			request: &signerv2.AcquireOrRenewLeaseRequest{},
		},
		"acquire with spaces in name": {
			method:  signerv2.SignerService_AcquireOrRenewLease_FullMethodName,
			request: &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "replica a"},
		},
		"release with empty name": {
			method:  signerv2.SignerService_ReleaseLease_FullMethodName,
			request: &signerv2.ReleaseLeaseRequest{},
		},
		"release with spaces in name": {
			method:  signerv2.SignerService_ReleaseLease_FullMethodName,
			request: &signerv2.ReleaseLeaseRequest{ReplicaName: "replica a"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			interceptor := WithReplicaIdentity([]string{tt.method}, true)
			_, err := interceptor(context.Background(), tt.request, &grpc.UnaryServerInfo{FullMethod: tt.method}, func(context.Context, interface{}) (interface{}, error) {
				t.Fatal("handler called with an invalid replica name")
				return nil, nil
			})
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			require.Equal(t, invalidReplicaName, status.Convert(err).Message())
		})
	}
}
