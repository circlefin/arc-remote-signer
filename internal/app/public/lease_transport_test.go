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

package public

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	grpcServer "github.com/circlefin/arc-remote-signer/internal/common/grpc/server"
	"github.com/circlefin/arc-remote-signer/internal/common/replica"
	"github.com/circlefin/arc-remote-signer/proto/pb/signerv2"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type leaseTransportProbe struct {
	signerv2.UnimplementedSignerServiceServer
	leaseCalls atomic.Int32
}

func (p *leaseTransportProbe) AcquireOrRenewLease(ctx context.Context, req *signerv2.AcquireOrRenewLeaseRequest) (*signerv2.AcquireOrRenewLeaseResponse, error) {
	if id, ok := replica.FromContext(ctx); !ok || id.String() != req.ReplicaName {
		return nil, status.Error(codes.Internal, "acquire replica identity missing")
	}
	p.leaseCalls.Add(1)
	return &signerv2.AcquireOrRenewLeaseResponse{Granted: true, TtlMs: 1000}, nil
}

func (p *leaseTransportProbe) ReleaseLease(ctx context.Context, req *signerv2.ReleaseLeaseRequest) (*signerv2.ReleaseLeaseResponse, error) {
	if id, ok := replica.FromContext(ctx); !ok || id.String() != req.ReplicaName {
		return nil, status.Error(codes.Internal, "release replica identity missing")
	}
	p.leaseCalls.Add(1)
	return &signerv2.ReleaseLeaseResponse{}, nil
}

func (p *leaseTransportProbe) Sign(ctx context.Context, req *signerv2.SignRequest) (*signerv2.SignResponse, error) {
	if id, ok := replica.FromContext(ctx); !ok || id.String() != req.ReplicaName {
		return nil, status.Error(codes.Internal, "sign replica identity missing")
	}
	return &signerv2.SignResponse{Signature: []byte("signed")}, nil
}

func TestLeaseRPCTransportAuthentication(t *testing.T) {
	tests := []struct {
		name           string
		tls            bool
		mtls           bool
		wantLeaseCode  codes.Code
		wantLeaseCalls int32
	}{
		{name: "plaintext", wantLeaseCode: codes.Unauthenticated},
		{name: "server TLS only", tls: true, wantLeaseCode: codes.Unauthenticated},
		{name: "mTLS with different certificate name", tls: true, mtls: true, wantLeaseCode: codes.OK, wantLeaseCalls: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &grpcServer.Config{Host: "127.0.0.1"}
			clientCredentials := insecure.NewCredentials()
			if tt.tls {
				cfg.TLS, clientCredentials = leaseTestTLS(t, tt.mtls)
			}
			probe := &leaseTransportProbe{}
			params := newCreateServerParams(nil)
			params.SignerV2Svc = probe
			runnable, err := New(cfg, params)
			require.NoError(t, err)
			server := runnable.(*grpcServer.RunnableImpl)
			require.NoError(t, server.Run())
			t.Cleanup(func() {
				if err := server.Shutdown(context.Background()); err != nil {
					t.Errorf("shutdown lease transport server: %v", err)
				}
			})
			conn, err := grpc.NewClient(server.Addr().String(), grpc.WithTransportCredentials(clientCredentials))
			require.NoError(t, err)
			t.Cleanup(func() {
				if err := conn.Close(); err != nil {
					t.Errorf("close lease transport client: %v", err)
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client := signerv2.NewSignerServiceClient(conn)
			acquire, acquireErr := client.AcquireOrRenewLease(ctx, &signerv2.AcquireOrRenewLeaseRequest{ReplicaName: "replica-a", SessionId: []byte("process")})
			_, releaseErr := client.ReleaseLease(ctx, &signerv2.ReleaseLeaseRequest{ReplicaName: "replica-a", SessionId: []byte("process")})
			require.Equal(t, tt.wantLeaseCode, status.Code(acquireErr))
			require.Equal(t, tt.wantLeaseCode, status.Code(releaseErr))
			require.Equal(t, tt.wantLeaseCode == codes.OK, acquire.GetGranted())
			require.Equal(t, tt.wantLeaseCalls, probe.leaseCalls.Load())
			sign, err := client.Sign(ctx, &signerv2.SignRequest{
				ReplicaName: "replica-a", Message: []byte("proof"),
				Metadata: &signerv2.SigningMetadata{Kind: signerv2.MessageKind_MESSAGE_KIND_VALIDATOR_PROOF},
			})
			require.NoError(t, err)
			require.Equal(t, []byte("signed"), sign.Signature)
			sign, err = client.Sign(ctx, &signerv2.SignRequest{
				ReplicaName: "replica-a", SessionId: []byte("process"), Message: []byte("vote"),
			})
			if tt.mtls {
				require.NoError(t, err)
				require.Equal(t, []byte("signed"), sign.GetSignature())
			} else {
				require.Equal(t, codes.Unauthenticated, status.Code(err))
			}
		})
	}
}

func leaseTestTLS(t *testing.T, mutual bool) (*grpcServer.TLSConfig, credentials.TransportCredentials) {
	t.Helper()
	now := time.Now()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lease test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPublic, caPrivate)
	require.NoError(t, err)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caPEM))
	issue := func(serial int64, usage x509.ExtKeyUsage, uri string) ([]byte, []byte) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), DNSNames: []string{"localhost"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		if uri != "" {
			parsed, err := url.Parse(uri)
			require.NoError(t, err)
			leaf.URIs = []*url.URL{parsed}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, public, caPrivate)
		require.NoError(t, err)
		key, err := x509.MarshalPKCS8PrivateKey(private)
		require.NoError(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	}
	serverPEM, serverKey := issue(2, x509.ExtKeyUsageServerAuth, "")
	dir := t.TempDir()
	certFile, keyFile, caFile := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"), filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(certFile, serverPEM, 0600))
	require.NoError(t, os.WriteFile(keyFile, serverKey, 0600))
	require.NoError(t, os.WriteFile(caFile, caPEM, 0600))
	serverConfig := &grpcServer.TLSConfig{Enabled: true, Cert: certFile, Key: keyFile, ClientAuth: grpcServer.ClientAuthConfig{Enabled: mutual, CA: caFile}}
	clientConfig := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	if mutual {
		clientPEM, clientKey := issue(3, x509.ExtKeyUsageClientAuth, "spiffe://other-replica")
		certificate, err := tls.X509KeyPair(clientPEM, clientKey)
		require.NoError(t, err)
		clientConfig.Certificates = []tls.Certificate{certificate}
	}
	return serverConfig, credentials.NewTLS(clientConfig)
}
