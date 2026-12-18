# Architecture

This document describes the three runtime processes across two trust domains, runtime flows, security model, deployment topology, and API surface of Arc Remote Signer.

For day-to-day build/run commands, see [development.md](development.md).
For test conventions, see [testing.md](testing.md).

## Overview

Arc Remote Signer uses **three runtime processes across two trust domains**. The host application (`app run`) and standalone KMS traffic proxy (`app run-vsockproxy`) run on the EC2 host; the enclave application runs inside the Nitro Enclave. The trust boundary ensures that private key material never exists in either host process — all cryptographic operations happen exclusively inside the hardware-isolated enclave.

The host and enclave applications communicate over gRPC: TCP on localhost in dev/CI and VSOCK in Nitro production. In Nitro, VSOCK is the enclave's communication channel to the host. All inter-process contracts are typed and versioned via Protocol Buffers, and there is no shared memory or filesystem across the trust boundary.

```
              Arc Chain Validator
                     │ gRPC :10340
                     ▼
┌────────────────────────────────────────┐
│              EC2 Host                  │
│  ┌──────────┐  ┌──────────┐  ┌───────┐ │
│  │  Public  │─▶│ Service  │─▶│  Sec  │─┼──▶ AWS Secrets Manager
│  │(Handlers)│  │ (Signer) │  │  Mgr  │ │
│  └──────────┘  └──────────┘  └───────┘ │
│  Host application (`app run`)           │
│                                         │
│  `app run-vsockproxy` (separate process)├──▶ AWS KMS
└────────────────────┬───────────────────┘
                     │ gRPC :10350
                     │ TCP (dev/CI), VSOCK (Nitro)
                     ▼
┌────────────────────────────────────────┐
│              Nitro Enclave             │
│  ┌──────────┐  ┌──────────┐  ┌───────┐ │
│  │  Public  │─▶│  Key /   │─▶│  Key  │ │
│  │(Handlers)│  │  Attn    │  │ Store │ │
│  └──────────┘  └──────────┘  └───────┘ │
│  ┌──────────────────────────────┐      │
│  │ KMS client + NSM + awsproxy  │      │
│  └──────────────────────────────┘      │
└────────────────────────────────────────┘
```

The enclave owns the KMS client. In Nitro mode, it attaches its NSM attestation
as KMS `RecipientInfo`. Requests travel through the enclave-side `awsproxy` and
the host-side `vsockproxy`. For standard AWS KMS, the host proxy dials the
regional endpoint from the route header. It limits routes to regions from the
configured ARNs. For LocalStack, the host proxy dials the fixed LocalStack
service endpoint. Nitro mode does not support LocalStack.

- **Host application** (`app run`, `internal/app/`) — serves the version 1 and
  version 2 signer APIs. The host application persists the wrapped key in
  Secrets Manager. The host application enforces the durable watermark for
  version 2 in DynamoDB. It passes temporary AWS credentials, KMS key ARNs, and
  the LocalStack selector during enclave initialization. The host application
  does not construct KMS requests. The host application does not handle
  plaintext data keys.
- **KMS traffic proxy** (`app run-vsockproxy`, `internal/vsockproxy/`) — runs as a separate host process. It forwards opaque KMS traffic to LocalStack or to AWS regions from the configured KMS key ARNs.
- **Enclave application** (`internal/enclave/`) — owns the AWS KMS client and performs all cryptographic operations (data-key mint/decrypt, key generation, decryption, signing), manages key material in memory, and requests attestation documents from the Nitro Security Module (NSM).

The enclave binary is packaged as an **Enclave Image File (EIF)**, which is cryptographically measured at build time. The PCR measurements in the attestation document reflect this image, allowing KMS key policies to enforce that decryption can only happen inside a known, unmodified enclave build.

## Runtime Flows

The following sections describe how the runtime processes interact, from initial startup through key generation and steady-state signing.

### Startup Sequence

On startup, the host reads the configured secret from Secrets Manager. The host
also gets temporary AWS credentials. The host reads the KMS settings. If the secret
contains a key envelope, the host calls Enclave `Initialize` with that envelope.
If the secret is empty, the host calls `Initialize` with the configured
algorithm. The enclave recovers or generates the signing key. In Nitro mode,
the enclave asks NSM to make a signed attestation for the public key. The
enclave sets the Ready state only after all required operations succeed.

```
Host application       Secrets Manager       Enclave                 AWS KMS
       │                       │                  │                       │
       │── GetSecretValue ────▶│                  │                       │
       │◀─ envelope or empty ──│                  │                       │
       │                       │                  │                       │
       │── Initialize(source, credentials, ARNs) ▶│                       │
       │                       │                  │── Decrypt or          │
       │                       │                  │   GenerateDataKey ───▶│
       │                       │                  │◀─ key data ───────────│
       │◀─ key + document + optional envelope ───│                       │
       │── PutSecretValue ────▶│  (new key only)  │                       │
       │                       │                  │                       │
  [ready to serve requests]
```

### Key Generation Flow

Key generation occurs when the configured Secrets Manager secret is empty.
`Initialize` calls KMS `GenerateDataKey`. `Initialize` makes the signing key.
`Initialize` encrypts the private key. `Initialize` returns a `SecretEnvelope`.
The host validates the envelope. The host writes the envelope to Secrets
Manager. The host does not start the public signer before this write succeeds.

The host keeps only the public key and its attestation document in memory after
startup. Only enclave memory contains the plaintext private key and plaintext
data key.

### Signing Flow

The host does not keep the `SecretEnvelope` after startup. The host does not
read Secrets Manager during signing.

Version 1 uses this signing process:

1. The host validates the message.
2. The host sends the message to the enclave `SignMessage` RPC.
3. The enclave signs the message with the key in the Ready state.

Version 2 adds durable and in-memory watermark enforcement:

1. The host validates the message and metadata.
2. The host derives a watermark candidate.
3. The host acquires the signing permit shared by all watermarked kinds.
4. The host calls `CompareAndAdvance` in the durable repository.
5. The host calls the enclave only after a confirmed advance or an identical retry.
6. The host sends the original message and metadata to the enclave `SignMessage` RPC.
7. The enclave gets the key from the Ready state.
8. The enclave applies the in-memory watermark.
9. The enclave signs the message.
10. The host releases the signing permit after the enclave call returns.

Waiting for the permit respects request cancellation and deadlines.
`VALIDATOR_PROOF`, `TELEMETRY`, and `DELEGATION` requests do not acquire the permit.

The host does not use the durable repository for `VALIDATOR_PROOF`,
`TELEMETRY`, or `DELEGATION` requests. The enclave does not apply its in-memory
watermark to these requests. The host and enclave require this 49-byte telemetry message:
`arc/telemetry/v1\0` followed by a 32-byte digest. A repository failure stops
a watermarked request before the enclave call. Version 2 does not call version
1 after a failure.

For signer v2 `DELEGATION` requests, height and round must be absent. The host
and enclave require exactly 142 bytes. The message starts with `arc/auth/v1\0`,
a one-byte domain length of 9, and `arc-boost`. The host forwards the original bytes. The enclave
signs them without advancing its watermark. The node must use v2 and must not
send a delegation under a different kind when the signer does not support it.

These prefix, length, and domain checks apply only to `DELEGATION` requests.
Version 1 and `VALIDATOR_PROOF` retain opaque-byte signing. Those paths can sign
delegation-prefixed bytes without applying the delegation format checks.

```
Validator       Host application       DynamoDB       Enclave       AWS KMS
    │                   │                  │              │              │
    │── v2 Sign ───────▶│                  │              │              │
    │                   │── CompareAnd ───▶│              │              │
    │                   │   Advance        │              │              │
    │                   │◀─ confirmed ─────│              │              │
    │                   │── SignMessage(metadata) ───────▶│              │
    │                   │                  │              │ watermark;   │
    │                   │                  │              │ sign         │
    │                   │◀─ signature ────────────────────│              │
    │◀─ signature ──────│                  │              │              │
```

The host does not use DynamoDB for version 1, `VALIDATOR_PROOF`, `TELEMETRY`,
or `DELEGATION` requests.

### Public Key Attestation Flow

During signer initialization, Enclave `Initialize` returns the public key and
its attestation document. The host keeps both values in memory. The host also reads
the earliest certificate expiry from the document. For a refresh, the host
calls Enclave `GetPublicKey` with an empty request. The enclave gets the public
key from the Ready state. In Nitro mode, the enclave asks NSM to make a signed
attestation document. The signed `user_data` field contains the exact public
key bytes.

Each public `SignerService.PublicKey` request returns the pair from host memory.
The request does not call the enclave or NSM. The request does not contain a
nonce. The cache does not use a fixed TTL. A background task gets a new document
before the first certificate expires. It only accepts the same public key and a
later certificate expiry. A refresh error keeps the last valid document and
starts a bounded retry. `PublicKey` returns `Unavailable` after the document
expires.

The signed timestamp records when NSM created the document. It does not prove
that the enclave is currently live.

An external verifier runs outside the host and proxy trust boundary. It rejects
a missing or empty document. It validates the NSM signature and certificate
chain against a pinned AWS Nitro root CA. It checks each certificate validity
period at verification time. The verifier also validates the PCR values. The
verifier checks that `user_data` matches `public_key`. In dev/CI, the enclave
returns an empty attestation document.

```
Signer startup     Host application       Enclave                  NSM
    │                      │                  │                       │
    │                      │◀─ Initialize response                     │
    │                      │  cache pair      │                       │
    │                      │                  │                       │
Validator                  │                  │                       │
    │── PublicKey() ──────▶│                  │                       │
    │◀─ cached pair ───────│                  │                       │
    │                      │                  │                       │
    │                      │── GetPublicKey ─▶│                       │
    │                      │                  │── Attest(public key) ▶│
    │                      │                  │◀─ signed document ────│
    │                      │◀─ key + document │                       │
    │                      │  refresh cache   │                       │
```

### Multi-Region KMS Routing and Failover

`APP_PROVIDER_AWSKMS_ARNS` accepts one or more KMS key ARNs (typically the regional replicas of a multi-region key). The enclave builds one KMS client per ARN, each pinned to that ARN's region, and fails over across them in order: if a KMS call fails, the failing client is moved to the back and the next ARN's region is tried, so a single-region KMS disruption degrades to the next configured region rather than failing the request.

Because the enclave has no direct network access, each KMS call uses the proxy chain:

1. The enclave's KMS client prepends a small route header (AWS service + region) when it connects to the enclave-side `awsproxy`, which relays it alongside the request bytes over TCP in dev/CI or VSOCK in Nitro production
2. The host-side `vsockproxy` reads that header. It dials LocalStack when `APP_PROVIDER_AWSKMS_LOCALSTACK_ENABLED=true`.
3. Otherwise, `vsockproxy` dials `kms.<region>.amazonaws.com:443`. The configured ARN regions form an **allowlist**. The proxy rejects a route for another region.

The allowlist is a security control, not just routing: the host relays bytes it cannot decrypt on behalf of the enclave, and bounding the dial target to the operator-configured ARN regions prevents the relayed stream from being used to reach an arbitrary host (SSRF). The host `vsockproxy` therefore consumes the same `APP_PROVIDER_AWSKMS_ARNS` value as the enclave to build this allowlist.

The enclave independently requires the credentials region and every KMS ARN
region to appear in its compiled AWS commercial KMS region allowlist. Unknown
values and non-commercial partitions are rejected before any endpoint, TLS
server name, proxy route, or SDK client is constructed. When AWS adds a region
to the [KMS endpoints reference](https://docs.aws.amazon.com/general/latest/gr/kms.html),
the enclave validator and its positive region test must be updated together.
The resulting EIF has new PCR measurements, so deploying it also requires the
normal image release and KMS key policy rollout.

## Security Model

Arc Remote Signer protects validator private keys through hardware isolation, envelope encryption, and attestation-backed controls.

### Security Guarantees

| Threat | Protection |
|--------|------------|
| Privileged access | Keys isolated in hardware-backed enclave; root/hypervisor cannot access |
| Memory inspection | CPU-enforced memory isolation; no shared memory with host |
| Malware and code tampering | Validated code identity verified via attestation |
| Key exfiltration | Private keys never leave the enclave in plaintext; the validator-facing API returns only public keys and signatures |
| Key at rest | Private key stored in Secrets Manager encrypted with AES-GCM data key; data key itself encrypted by AWS KMS — neither is usable without enclave decryption |

### Envelope Encryption

Arc Remote Signer uses envelope encryption to protect validator private keys at rest. A per-validator data key encrypts the private key with AES-GCM, and AWS KMS protects that data key:

1. Validator private key encrypted with a data key
2. KMS-encrypted data key stored as a `CiphertextBlob`

```
Validator Private Key
  └── encrypted by Data Key (AES-GCM)
        └── Data Key encrypted by AWS KMS Key (`CiphertextBlob`)
```

Attestation protects the separate KMS response path. The enclave process generates an in-memory RSA key pair, and NSM signs an attestation document containing the RSA public key. With that attestation in `RecipientInfo`, KMS returns the data key as `CiphertextForRecipient`, encrypted to the attested public key. The proxy chain can relay that response but cannot decrypt it; the enclave process decrypts it with the corresponding in-memory RSA private key.

### Attestation and KMS Integration

Attestation binds recovery of KMS-protected data keys to an approved enclave release on an authorized parent EC2 instance. KMS key policies enforce PCR0, PCR1, PCR2, and PCR4 conditions. KMS encrypts successful responses to the attested enclave key. Host credentials alone cannot recover plaintext data keys on another host.

1. The enclave process generates an in-memory RSA key pair and asks NSM to sign an attestation document containing the RSA public key, PCR measurements, and metadata
2. The **enclave** owns the KMS client and attaches its attestation as `RecipientInfo` on KMS `GenerateDataKey` and `Decrypt` calls; `awsproxy` inside the enclave and `vsockproxy` on the host relay the network traffic without constructing the requests
3. KMS validates the attestation against the key policy and encrypts the response to the enclave's key (`CiphertextForRecipient`)
4. The enclave process decrypts the response with the corresponding in-memory RSA private key — the plaintext never leaves the enclave, even though the proxy chain carries the bytes

See the AWS documentation for further reference:
- [Using cryptographic attestation with AWS KMS](https://docs.aws.amazon.com/enclaves/latest/user/kms.html) — attestation flow and KMS key policy configuration
- [Cryptographic attestation support in AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/cryptographic-attestation.html) — KMS-side attestation mechanism details

```
Enclave                    awsproxy / host vsockproxy           AWS KMS
   │                                  │                              │
   │  (NSM attestation held           │                              │
   │   in-enclave)                    │                              │
   │── KMS request + attestation ────▶│── relay ────────────────────▶│
   │                                  │              (KMS checks PCR │
   │                                  │               against policy)│
   │◀─ response encrypted ────────────│◀─ CiphertextForRecipient ────│
   │   to enclave key (relayed;       │                              │
   │   host cannot read it)           │                              │
   │  (RSA-decrypted in-enclave)      │                              │
```

## Deployment

Arc Remote Signer is deployed as a 1-to-1 sidecar alongside each Arc Chain validator node using Docker containers on AWS EC2 instances with Nitro Enclaves enabled.

### Docker Images

The `docker-bake.hcl` file specifies the Docker image targets. The project uses `docker buildx bake` to build these targets. The project has three production targets and one development target. The `enclave` target uses `docker/Dockerfile.enclave`. The build from this Dockerfile is reproducible. The signer targets use `docker/Dockerfile`:

1. **enclave** (`docker/Dockerfile.enclave`) runs inside an AWS Nitro Enclave.
   - The build uses the `prod` tag.
   - The enclave listens on port `10350` over VSOCK.
   - The entry point is `run_enclave.sh`.
2. **signer** (`docker/Dockerfile`) runs the production host application outside the enclave.
   - The build uses the `prod` tag.
   - The host handles external gRPC requests.
   - The host communicates with the enclave over VSOCK.
   - The image does not contain development configuration or executables.
   - The host listens on port `10340` for the gRPC API.
   - The entry point is `run_proxy.sh`.
3. **signer-with-enclave** (`docker/Dockerfile`) is the complete production image.
   - The image includes the proxy and enclave applications.
   - The image contains the enclave image file (EIF).
   - The launcher always starts the VSOCK proxy, the EIF, and the host application.
   - The entry point is `run.sh`.
4. **signer-dev** (`docker/Dockerfile`) is the local and CI development image.
   - The image uses the common runtime base image.
   - The image does not inherit from `signer`.
   - The image uses the development host and enclave builds.
   - The image contains the standalone enclave executable and the development startup script.
   - The launcher starts the enclave process directly over TCP.
   - The image does not use a Nitro EIF.
   - The image is not part of the production image matrix.

#### Secure EIF boundary

Production uses one `enclave` target and one EIF. The build configuration has no
debug EIF target. Staging and production use the same `signer-with-enclave`
image digest.

The host does not send `APP_ENV`, Datadog variables, logs, traces, or metrics to
the EIF. The enclave launcher sends standard output and standard error to
`/dev/null`. Host configuration and host observability continue to operate
outside the enclave.

The `signer-dev` target runs the enclave executable as a host process outside a
Nitro enclave. It can show local process logs. It does not have the security
boundary of the production EIF.

CI uses a test-only shell wrapper. The wrapper adds the Nitro CLI `--debug-mode`
option when it starts the production EIF. The production launcher does not
accept this option. Debug mode does not change the EIF bytes. This test does not
validate a production KMS policy that uses PCR values.

### Using and Building Images

#### Circle-published production image

Circle publishes the tested production image to Cloudsmith. See
[Reproducible Enclave Builds](../README.md#reproducible-enclave-builds) for the
registry location. The linked section explains how Circle delivers the image to
partners.

Use the supplied token to log in to Cloudsmith. Use the supplied image reference
to pull the image. Record the image digest after the pull:

```bash
docker pull docker.cloudsmith.io/circle/arc/arc-remote-signer:<version>
docker image inspect \
  --format '{{ index .RepoDigests 0 }}' \
  docker.cloudsmith.io/circle/arc/arc-remote-signer:<version>
```

Use the recorded digest in the deployment configuration. Read the PCR0, PCR1,
and PCR2 values from the labels on the pulled image. Configure the KMS key
policy with the PCR0, PCR1, and PCR2 values and the calculated parent instance
PCR4 value. You do not have to build an EIF when you use the Circle-published
image.

#### Local `signer-dev` image (macOS or Linux)

Use this command to build the `signer-dev` target. Use this image to run the host and enclave processes in a local environment. This build does not require `nitro-cli` or an EIF:

```bash
make local-enclave-docker
```

The `app-builder` stage builds the development host, the production host, and
the development enclave executable. The production host uses the
`prod` tag. You do not need a precompiled binary. The
`docker buildx bake` command does all build steps. The production `signer` and
`signer-with-enclave` targets do not contain development assets.

#### Custom production image with bundled enclave (`signer-with-enclave`)

The `signer-with-enclave` target bundles a real Enclave Image File (EIF). Building the EIF only requires the `nitro-cli` binary — **a Nitro-Enclaves-enabled EC2 host is not needed to build an EIF**; that is only required to run an enclave.

Use the following commands only if you build a custom image from the public
source code. Record the measured PCR values (PCR0, PCR1, and PCR2). If you
publish the custom image, record the registry digest after publication.
Configure the KMS key policy with the measured PCR0, PCR1, and PCR2 values and
the calculated parent instance PCR4 value.

1. Use the official AWS guide to install `nitro-cli`: https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave-cli-install.html

2. Create a `docker-container` builder. The `enclave` target for
   `docker buildx bake` uses `rewrite-timestamp=true` to create a reproducible
   build. This option requires the `docker-container` driver and BuildKit 0.13.0
   or later:

   ```bash
   docker buildx create --name enclave-builder --driver docker-container --use
   ```

3. Run the end-to-end build:

   ```bash
   # 1. Build the enclave Docker image
   docker buildx bake --provenance=false --allow fs.read=./docker/certs enclave

   # 2. Package the Docker image into an EIF
   nitro-cli build-enclave \
     --docker-uri nitro-enclave-signer/enclave:latest \
     --output-file enclave.eif

   # 3. Record the PCR values
   nitro-cli describe-eif \
     --eif-path enclave.eif \
     > describe_eif.json

   PCR0="$(jq -er '.Measurements.PCR0' describe_eif.json)"
   PCR1="$(jq -er '.Measurements.PCR1' describe_eif.json)"
   PCR2="$(jq -er '.Measurements.PCR2' describe_eif.json)"

   # 4. Bundle the EIF and PCR labels into the final custom image
   docker buildx bake \
     --set "signer-with-enclave.args.ENCLAVE_EIF=./enclave.eif" \
     --set "signer-with-enclave.args.ENCLAVE_PCR0=${PCR0}" \
     --set "signer-with-enclave.args.ENCLAVE_PCR1=${PCR1}" \
     --set "signer-with-enclave.args.ENCLAVE_PCR2=${PCR2}" \
     signer-with-enclave
   ```

> [!NOTE]
> Different versions of `nitro-cli` can change the EIF build measurements even
> when the application code is identical. Pin `nitro-cli` to a specific version.
> For every new EIF, record PCR0, PCR1, and PCR2 again and coordinate any KMS key
> policy updates before deployment.

### AWS Prerequisites

Before deploying, provision the following AWS resources in the account that will run the signer. All snippets below use placeholder values (account ID `000000000000`, region `us-east-1`, etc.) — replace them with your own before applying.

#### EC2 host

- Nitro Enclaves enabled instance (for example: `m5.xlarge`, `c5.xlarge`)
- VPC configuration with security groups that allow inbound traffic from the validator node to the signer's gRPC port
- Enclave resources allocated via `/etc/nitro_enclaves/allocator.yaml` (memory, vCPUs sized for your workload)
- `nitro-cli` installed on the deployment host (needed to run the enclave image). If you are building the EIF on a separate machine, install `nitro-cli` there too — but the deployment host only needs it at runtime:
  - **Amazon Linux 2:** install and configure:
    ```bash
    sudo amazon-linux-extras enable aws-nitro-enclaves-cli
    sudo yum install -y aws-nitro-enclaves-cli aws-nitro-enclaves-cli-devel
    sudo usermod -aG ne $USER && sudo usermod -aG docker $USER
    sudo systemctl enable --now nitro-enclaves-allocator.service
    sudo systemctl enable --now docker
    ```
  - **Amazon Linux 2023:** install and configure:
    ```bash
    sudo dnf install -y aws-nitro-enclaves-cli aws-nitro-enclaves-cli-devel
    sudo usermod -aG ne $USER && sudo usermod -aG docker $USER
    sudo systemctl enable --now nitro-enclaves-allocator.service
    sudo systemctl enable --now docker
    ```
  - **Other distros (Ubuntu, Debian, …):** build from source from [aws/aws-nitro-enclaves-cli](https://github.com/aws/aws-nitro-enclaves-cli)
  - Full install guide: [Install the Nitro Enclaves CLI](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave-cli-install.html)

#### AWS KMS key

The signer uses **envelope encryption**: a symmetric AWS KMS key wraps a per-validator data key, which encrypts the validator private key stored in Secrets Manager.

- Create a **symmetric** key with key spec `SYMMETRIC_DEFAULT`. **Asymmetric and RSA keys are not supported.**
- A **multi-region** key is recommended — `APP_PROVIDER_AWSKMS_ARNS` accepts multiple ARNs and the signer fails over across them.
- The policy must allow `kms:Decrypt` and `kms:GenerateDataKey` only when `kms:RecipientAttestation:PCR0`, `PCR1`, `PCR2`, and `PCR4` match the approved enclave release and parent EC2 instance.

##### Enclave measurements and identity

AWS Nitro Enclaves attestation provides cryptographic measurements in Platform Configuration Registers (PCRs):

- **PCR0**: SHA-384 hash of the Enclave Image File (EIF).
- **PCR1**: SHA-384 hash of the Linux kernel and bootstrap ramfs.
- **PCR2**: SHA-384 hash of the user applications.
- **PCR4**: SHA-384 hash of the parent EC2 instance ID.

PCR0, PCR1, and PCR2 establish the approved enclave release identity. PCR4 establishes the deployment identity of the parent EC2 instance. Requiring all four measurements prevents an attacker who compromises the host from copying credentials and ciphertexts to decrypt validator keys on another EC2 instance.

##### Obtaining and calculating PCR values

For the Circle-published image, use the digest that you recorded in
[Circle-published production image](#circle-published-production-image). Read
the PCR labels from that exact digest:

```bash
docker image inspect \
  --format $'PCR0: {{ index .Config.Labels "enclave.pcr0" }}\nPCR1: {{ index .Config.Labels "enclave.pcr1" }}\nPCR2: {{ index .Config.Labels "enclave.pcr2" }}' \
  docker.cloudsmith.io/circle/arc/arc-remote-signer@sha256:<digest-value>
```

For a custom image, record the PCR values from the build output or run `describe-eif`:

```bash
nitro-cli describe-eif \
  --eif-path enclave.eif \
  > describe_eif.json

PCR0="$(jq -er '.Measurements.PCR0' describe_eif.json)"
PCR1="$(jq -er '.Measurements.PCR1' describe_eif.json)"
PCR2="$(jq -er '.Measurements.PCR2' describe_eif.json)"
```

Calculate the `PCR4` measurement for the parent EC2 instance. `PCR4` is the SHA-384 hash of 48 null bytes (`\x00` * 48) followed by the UTF-8 instance ID string (for example, `i-0123456789abcdef0`):

```bash
# Retrieve instance ID via IMDSv2
TOKEN="$(curl -s -S -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")"
INSTANCE_ID="$(curl -s -S -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/instance-id)"

# Calculate the SHA-384 PCR4 measurement
python3 -c 'import hashlib, sys; h=hashlib.sha384(b"\x00"*48 + sys.argv[1].encode("utf-8")); print(h.hexdigest())' "$INSTANCE_ID"
```

Use the measured PCR0, PCR1, and PCR2 values and the calculated PCR4 value in the KMS key policy. Do not use measurements from an unverified build or a different instance.

##### Canonical key policy

The following key policy uses six controls:

1. A dedicated administration role can manage the key. This policy does not
   authorize the role to call `Decrypt`, `GenerateDataKey`, or `CreateGrant`.
2. Explicit `Deny` statements reject data-key requests that omit any required
   measurement (`PCR0`, `PCR1`, `PCR2`, or `PCR4`).
3. Explicit `Deny` statements reject data-key requests containing unexpected
   measurements. Each measurement has a separate `Deny` statement with a
   `StringNotEqualsIgnoreCase` condition. Do not combine negative conditions
   into a single statement. A combined negative condition can permit unexpected
   access if condition semantics evaluate partially.
4. The policy denies `CreateGrant`. The signer does not need grants. Without
   this denial, an existing KMS grant can authorize new access.
5. The policy denies `ReEncryptFrom`. Without this denial, a caller can rewrap a
   stored encrypted data key under a key that the host controls. The `ReEncrypt`
   API has no `Recipient` parameter.
6. A separate `Allow` statement authorizes the signer host role only when the
   request contains matching `PCR0`, `PCR1`, `PCR2`, and `PCR4` measurements.

Use the complete policy when you create the primary key. Do not use the AWS
default policy. While the default policy is active, an IAM policy can authorize
a data-key request that has no recipient attestation.

The principal that creates a key must have `kms:CreateKey` in its IAM policy.
This requirement applies in the primary region and each replica region. A key
policy cannot authorize `kms:CreateKey`.

> **Example only. Replace both role ARNs. Replace the account ID. Replace the
> PCR placeholders with your recorded measurements.**
>
> Do not authorize the AWS account principal to call `kms:*`. If the key policy
> authorizes the AWS account principal to call `kms:*`, IAM policies can
> authorize requests without attestation.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowKeyAdministration",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::000000000000:role/arc-signer-key-admin"
      },
      "Action": [
        "kms:CancelKeyDeletion",
        "kms:DescribeKey",
        "kms:DisableKey",
        "kms:DisableKeyRotation",
        "kms:EnableKey",
        "kms:EnableKeyRotation",
        "kms:GetKeyPolicy",
        "kms:GetKeyRotationStatus",
        "kms:ListGrants",
        "kms:PutKeyPolicy",
        "kms:ReplicateKey",
        "kms:RevokeGrant",
        "kms:ScheduleKeyDeletion",
        "kms:UpdateKeyDescription",
        "kms:UpdatePrimaryRegion"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyDataKeyOperationsWithoutPCR0",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "*",
      "Condition": {
        "Null": {
          "kms:RecipientAttestation:PCR0": "true"
        }
      }
    },
    {
      "Sid": "DenyDataKeyOperationsWithoutPCR1",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "*",
      "Condition": {
        "Null": {
          "kms:RecipientAttestation:PCR1": "true"
        }
      }
    },
    {
      "Sid": "DenyDataKeyOperationsWithoutPCR2",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "*",
      "Condition": {
        "Null": {
          "kms:RecipientAttestation:PCR2": "true"
        }
      }
    },
    {
      "Sid": "DenyDataKeyOperationsWithoutPCR4",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "*",
      "Condition": {
        "Null": {
          "kms:RecipientAttestation:PCR4": "true"
        }
      }
    },
    {
      "Sid": "DenyDataKeyOperationsForUnexpectedPCR0",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotEqualsIgnoreCase": {
          "kms:RecipientAttestation:PCR0": "TRUSTED_PCR0_FOR_SELECTED_IMAGE_DIGEST"
        }
      }
    },
    {
      "Sid": "DenyDataKeyOperationsForUnexpectedPCR1",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotEqualsIgnoreCase": {
          "kms:RecipientAttestation:PCR1": "TRUSTED_PCR1_FOR_SELECTED_IMAGE_DIGEST"
        }
      }
    },
    {
      "Sid": "DenyDataKeyOperationsForUnexpectedPCR2",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotEqualsIgnoreCase": {
          "kms:RecipientAttestation:PCR2": "TRUSTED_PCR2_FOR_SELECTED_IMAGE_DIGEST"
        }
      }
    },
    {
      "Sid": "DenyDataKeyOperationsForUnexpectedPCR4",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotEqualsIgnoreCase": {
          "kms:RecipientAttestation:PCR4": "TRUSTED_PCR4_FOR_PARENT_INSTANCE_ID"
        }
      }
    },
    {
      "Sid": "DenyGrantCreation",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "kms:CreateGrant",
      "Resource": "*"
    },
    {
      "Sid": "DenyReEncryptFrom",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "kms:ReEncryptFrom",
      "Resource": "*"
    },
    {
      "Sid": "AllowAttestedDataKeyOperations",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::000000000000:role/arc-signer-host"
      },
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "*",
      "Condition": {
        "StringEqualsIgnoreCase": {
          "kms:RecipientAttestation:PCR0": "TRUSTED_PCR0_FOR_SELECTED_IMAGE_DIGEST",
          "kms:RecipientAttestation:PCR1": "TRUSTED_PCR1_FOR_SELECTED_IMAGE_DIGEST",
          "kms:RecipientAttestation:PCR2": "TRUSTED_PCR2_FOR_SELECTED_IMAGE_DIGEST",
          "kms:RecipientAttestation:PCR4": "TRUSTED_PCR4_FOR_PARENT_INSTANCE_ID"
        }
      }
    }
  ]
}
```

References:

- [Using cryptographic attestation with AWS KMS](https://docs.aws.amazon.com/enclaves/latest/user/kms.html)
- [AWS KMS Nitro Enclaves condition keys](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-nitro-enclave.html)
- [Grants in AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)
- [ReEncrypt](https://docs.aws.amazon.com/kms/latest/APIReference/API_ReEncrypt.html)

The IAM policy for the EC2 host does not need permissions for KMS data-key
operations. Do not add a key policy statement that authorizes `Decrypt` or
`GenerateDataKey` without recipient attestation. Do not add a KMS grant that
authorizes these operations. Do not authorize `ReEncryptFrom` on the signer key.
The policy denies `CreateGrant` for every principal. The signer key does not need
grants. Do not authorize the signer host role to call `kms:PutKeyPolicy`. Do not
authorize the signer host role to assume the key administration role. The key
administration role can change the key policy. Protect the key administration
role. Preserve an approved method to recover administrative access to the key.

When you update a key policy, AWS KMS does not delete existing grants. Before
production use, assume the key administration role. List the grants for the
primary key and every replica:

```bash
aws kms list-grants \
  --key-id "$KEY_ARN" \
  --region "$REGION"
```

Revoke each grant that includes `Decrypt`, `GenerateDataKey`, `ReEncryptFrom`,
or `CreateGrant`. The signer does not need grants for these operations. Run the
following command for each grant that you must revoke:

```bash
aws kms revoke-grant \
  --key-id "$KEY_ARN" \
  --grant-id "$GRANT_ID" \
  --region "$REGION"
```

Run `list-grants` again. Record the result. The explicit denies prevent an
existing grant from authorizing the denied operations. You must still remove
each grant that permits a denied operation.

##### Multi-region replication

Apply the complete policy to the primary key and each multi-region replica key.
The release measurements (PCR0, PCR1, and PCR2) are identical across all regions
for the same EIF. The deployment measurement (PCR4) is identical across regions
because it binds to the parent EC2 instance. Add the ARN for a replica to
`APP_PROVIDER_AWSKMS_ARNS` only after all tests for that replica pass.

##### Instance replacement procedure

This procedure assumes the old and new releases use the same watermark
storage layout. An upgrade from namespace items to aggregate state requires
stopping every old signer before starting the new signer in step 4. Validate
the legacy watermark data and runtime IAM permissions before the upgrade.
After the first aggregate write, do not restart the legacy release for rollback.
This storage migration requires a coordinated cutover with a signing outage.

Follow these steps to replace the parent EC2 instance with the same storage layout:

1. **Launch the new instance**:
   Launch a new EC2 instance with Nitro Enclaves enabled.
   Record the instance ID of the new instance.

2. **Calculate the new PCR4 measurement**:
   Calculate the PCR4 measurement for the new instance ID.

3. **Update key policies across all regions**:
   Update the KMS key policy on the primary key and all replica keys.
   Add the new PCR4 measurement to `AllowAttestedDataKeyOperations`:
   ```json
   "kms:RecipientAttestation:PCR4": [
     "OLD_PCR4_VALUE",
     "NEW_PCR4_VALUE"
   ]
   ```
   Update `DenyDataKeyOperationsForUnexpectedPCR4` to allow both values during cutover:
   ```json
   "StringNotEqualsIgnoreCase": {
     "kms:RecipientAttestation:PCR4": [
       "OLD_PCR4_VALUE",
       "NEW_PCR4_VALUE"
     ]
   }
   ```

4. **Deploy and validate the signer**:
   Deploy the approved signer release on the new EC2 instance.
   Start the signer container.
   Verify that the signer reads the validator key from Secrets Manager and KMS.
   Verify that health probes pass.

5. **Cut over and stop the old signer**:
   Route validator traffic to the new signer.
   Use the trusted EC2 control plane to stop the old instance, and wait until
   the instance reaches the `stopped` state. Verify that the old signer no
   longer accepts requests. Do not rely on an in-guest shutdown when the old
   host might be compromised.

   Removing the old PCR4 measurement does not stop a running enclave. The old
   enclave can continue signing with the validator key already cached in its
   memory without calling KMS again.

6. **Remove the old PCR4 measurement**:
   Update the KMS key policy across all regions.
   Remove the old PCR4 measurement from `AllowAttestedDataKeyOperations` and `DenyDataKeyOperationsForUnexpectedPCR4`.
   Verify that only the new PCR4 measurement remains authorized.

   This is the final rollback window for the old instance. To roll back, use
   the trusted EC2 control plane to stop the new instance and wait until it
   reaches the `stopped` state. Verify that the new signer no longer accepts
   requests. Restore the old PCR4 measurement to the key policies across all
   regions, restart and validate the old signer, and then route validator
   traffic back to it. Never run both signers at the same time with the same
   validator key.

7. **Terminate the old instance**:
   Terminate the stopped EC2 instance. Termination is irreversible. Any later
   rollback requires launching another instance and authorizing its new PCR4
   measurement.

##### Incident guidance for suspected host compromise

If you suspect an attacker compromised the parent host before you enforced PCR4:

1. **Begin validator key rotation immediately**:
   Adding PCR4 to the key policy does not protect a key that an attacker already
   recovered. If an attacker copied temporary credentials and decrypted the
   data key, the attacker can sign messages outside your infrastructure. Treat
   the old validator key as compromised.

2. **Create an isolated replacement environment**:
   Deploy a fresh EC2 instance with a new signer host role. Provision a new KMS
   key, including any required multi-region replicas, and apply the complete
   PCR0, PCR1, PCR2, and new-instance PCR4 policy to every key. Do not reuse the
   old secret, KMS key, or host role for the replacement validator.

3. **Generate and verify the new validator key**:
   Generate a new validator signing key in the new enclave and store its
   encrypted envelope in a new Secrets Manager secret protected by the new KMS
   key. Restart the new signer to clear its enclave memory. Verify that it can
   recover the new validator key and sign after restart using only the new
   secret, KMS key, and host role.

4. **Replace the compromised public key on-chain**:
   Submit the protocol-specific transaction that replaces or revokes the old
   validator public key; registering an additional key is not sufficient if
   the old key remains authorized. Wait for the transaction to reach the
   required finality. Verify that signatures from the new key are accepted and
   signatures from the old key are rejected.

5. **Stop and terminate the compromised host**:
   Use the trusted EC2 control plane to stop the compromised instance. Verify
   that the old signer no longer accepts requests, and then terminate the
   instance. Do not rely on an in-guest shutdown.

6. **Retire the old AWS recovery path**:
   Confirm that the replacement signer and all other workloads do not depend on
   the old secret, KMS key, or host role. Delete the old secret, revoke the old
   role sessions and permissions, and remove the old PCR4 measurement from all
   old KMS key policies. Disable an old KMS key only after confirming that no
   remaining workload uses it. These actions prevent future recovery of the old
   validator key, but the on-chain replacement in the previous step is what
   invalidates a copy that an attacker already recovered.

##### AWS key policy validation tests

Before production use, run the following positive and negative tests against the key policy:

1. **Positive test (Approved EIF on authorized instance)**:
   Start the approved EIF on the authorized parent EC2 instance.
   Verify that `kms:GenerateDataKey` and `kms:Decrypt` succeed through the attested enclave.

2. **Negative test (Unauthorized parent instance / stolen credentials)**:
   Copy the temporary IAM role credentials and encrypted secret envelope to a different EC2 instance.
   Start the same approved EIF on that different EC2 instance.
   Verify that KMS rejects the request with `AccessDeniedException` because PCR4 does not match.

3. **Negative test (Modified enclave image)**:
   Start an unapproved or modified EIF on the authorized EC2 instance.
   Verify that KMS rejects the request with `AccessDeniedException` because PCR0, PCR1, or PCR2 does not match.

4. **Negative test (Missing recipient attestation)**:
   Make a `kms:Decrypt` or `kms:GenerateDataKey` request directly from the host without recipient attestation.
   Verify that KMS rejects the request with `AccessDeniedException`.

5. **Negative test (Unauthorized grant or re-encryption)**:
   Call `CreateGrant` for the signer key. Verify that KMS rejects the request
   with `AccessDeniedException` because the key policy denies
   `kms:CreateGrant`.

   Call the `ReEncrypt` API with a ciphertext encrypted under the signer key as
   the source and a test-controlled KMS key as the destination. Verify that KMS
   rejects the request with `AccessDeniedException` because the signer key
   policy denies the required `kms:ReEncryptFrom` permission.

6. **Multi-Region validation**:
   Repeat these tests for every multi-region replica key.

7. **Auditor evidence**:
   Collect and record the following evidence for security auditors:
   - The active KMS key policy document for the primary key and all replicas (`aws kms get-key-policy`).
   - AWS CloudTrail event logs showing `AccessDeniedException` for all negative test attempts and success for authorized operations.
   - The immutable Git commit SHA of the approved release.

#### AWS Secrets Manager secret

Pre-create **one empty secret per validator**. The signer writes the wrapped validator key into it on the first run; on subsequent runs it reads the wrapped key back.

- **Secret type: Plaintext** (not key/value). The signer stores the wrapped key as a base64-encoded string in `SecretString`. Leave the initial value empty — the signer populates it on first run.

Recommended naming convention: `arc-chain/{env}/validator-{n}/key`.

> **Example only — replace the secret name and region with your own.**

```bash
aws secretsmanager create-secret \
  --name "arc-chain/dev/validator-1/key" \
  --description "Wrapped Arc validator signing key" \
  --region us-east-1
```

> **Note:** Create the secret using the CLI, not the AWS console. The signer treats any non-empty `SecretString` as an existing wrapped key and tries to base64-decode it on startup. The AWS console pre-fills the value with `{"":""}`, which is not empty and will cause startup to fail with `illegal base64 data`.

You will pass this name (or its full ARN) to the signer via `APP_SERVICE_SIGNER_KEYID`. On first run, if the secret has no stored value, the signer generates a new key and writes it automatically — no manual initialization needed.

#### DynamoDB table for version 2

Before starting the signer, provision its DynamoDB table in the region selected
by the host AWS configuration. Set `provider.dynamodb.tableName` in the host
configuration file or `APP_PROVIDER_DYNAMODB_TABLENAME` in the environment.
The default is `watermarks`, preserving existing deployments. The host reads
this table during startup even when validators still use protocol v1.
Watermark and lease/session repositories use the selected table; lease handlers
remain separate functionality. A missing or inaccessible table produces an
error; the signer never falls back to another table.

Use a single-region table. Do not use an MREC global table, because
its region-local conditional writes cannot enforce one shared signing state.

The table requires these keys:

| Attribute | DynamoDB type | Key role |
| --- | --- | --- |
| `validator_id` | String | Partition key |
| `namespace` | String | Sort key |

The partition value is the validator public key encoded as lowercase
hexadecimal. The `namespace` value is `state` for the aggregate watermark,
`lease` for the lease, or `session#<replica_name>` for a node session.
These item types share the table. They require no secondary indexes or
additional table attribute definitions.

For a new table, run the following commands with a provisioning role. Replace
the example region with the host region. The provisioning role needs
`dynamodb:CreateTable` and `dynamodb:DescribeTable` for creation and the waiter.

```bash
TABLE_NAME="${APP_PROVIDER_DYNAMODB_TABLENAME:-watermarks}"
aws dynamodb create-table \
  --region us-east-1 \
  --table-name "${TABLE_NAME}" \
  --attribute-definitions \
    AttributeName=validator_id,AttributeType=S \
    AttributeName=namespace,AttributeType=S \
  --key-schema \
    AttributeName=validator_id,KeyType=HASH \
    AttributeName=namespace,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST \
  --deletion-protection-enabled
aws dynamodb wait table-exists --region us-east-1 --table-name "${TABLE_NAME}"
```

Use different tables to isolate networks, or provision a dedicated table for
each validator. Within a network, every signer serving the same validator key
must use the same durable state, including after restarts and host replacement.
Keep a shared table if partition-key separation meets your deployment policy.

Changing the table setting does not migrate data. For an existing validator,
preserve its watermark history during any planned move. Never start it against
an empty replacement table or roll its watermark state back to an older backup.

If the table already has these keys, reuse it. Adding lease and session records
requires no table schema change or migration of aggregate watermark items.
Do not pre-create lease or session items. The repository creates them on the
first accepted write. Lease expiry and revocation deadlines use Unix
milliseconds checked by the host. Do not configure them as DynamoDB TTL
attributes or expire watermark items.

Lease RPCs use this table when enabled. Before enabling them, grant the host
role `dynamodb:DeleteItem` so graceful release can delete its session. Existing
tables need no schema changes. Lease operations use the existing KMS and
Secrets Manager permissions.

##### Configure lease RPCs

Leave lease RPCs disabled for Phase 1 deployments. To test lease RPCs, configure
these settings for the validator served by this signer.

| Setting | Required value |
| --- | --- |
| `service.lease.enabled` | Set to `true` to enable lease RPCs. The default is `false`. |
| `service.lease.ttlMS` | A duration from 1 to 30,000 milliseconds, chosen for the deployment. No default is supplied. |
| `service.lease.permittedReplicaNames` | A non-empty list of the stable names the validator nodes declare. Names must be unique and follow the same format as `Sign.replica_name`. |

Use `APP_SERVICE_LEASE_ENABLED`, `APP_SERVICE_LEASE_TTLMS`, and
`APP_SERVICE_LEASE_PERMITTEDREPLICANAMES` for environment overrides. Supply the
names as a comma-separated list. With lease RPCs enabled, an invalid or missing
TTL or replica list prevents startup. You can supply these settings while
lease RPCs are disabled. The signer initializes the lease repository only
when lease RPCs are enabled.

Enable server TLS and client authentication using
`APP_PUBLIC_SERVER_TLS_ENABLED`, `APP_PUBLIC_SERVER_TLS_CERT`,
`APP_PUBLIC_SERVER_TLS_KEY`, `APP_PUBLIC_SERVER_TLS_CLIENTAUTH_ENABLED`, and
`APP_PUBLIC_SERVER_TLS_CLIENTAUTH_CA`. Both lease RPCs require a verified client
certificate on the TCP listener, including loopback connections. A permitted
replica name alone does not authenticate a connection. The certificate URI SAN
comparison remains warning-only. Unix socket support is not included yet.

Clients must account for RPC elapsed time when setting a lease gate deadline.
The configured TTL in a response does not start again when the response arrives.
Lease requests use their own path and do not wait for the watermark signing
permit. Automatic failover remains a separate change.

With leases enabled, consensus signing requires a lease or a Phase 1 hold.
An existing node can continue to sign without a session ID while it holds
the Phase 1 hold. Upgrade that node using the same replica name. Its first
successful lease acquisition replaces the hold with the lease. Start a backup
only after the primary has acquired its lease and resumed signing. Run one
active signer host per validator and keep the same watermark table throughout
the upgrade.

A TCP client must present a verified certificate to use lease RPCs or sign with
a session ID. Keep the old node's transport available while it uses the hold.
If the existing listener is plaintext, coordinate the change to mTLS with
the primary upgrade. The current signer uses one public TCP listener.

#### IAM role on the EC2 host

Grant the host role `dynamodb:GetItem` on the configured table even if all
validators use protocol v1. The host initializes the v2 watermark repository
and reads the table before it serves either protocol. If the read fails, the
host stops during startup.

Replace the region, account ID, and `watermarks` in the example resource ARN
with the configured table values. `GetItem` and `UpdateItem` support watermarks
and leases.
`DeleteItem` supports session release. This permission covers the table,
including watermark items, so grant it only to the intended signer role.

```json
{
  "Effect": "Allow",
  "Action": [
    "dynamodb:GetItem",
    "dynamodb:UpdateItem",
    "dynamodb:DeleteItem"
  ],
  "Resource": "arn:aws:dynamodb:us-east-1:000000000000:table/watermarks"
}
```

The host role does not need table creation, table deletion, scan, query, or
transaction permissions for these repositories. The dev CI smoke policy is
managed separately from the production host role. Updating the CI policy does
not update production permissions.

The signer writes to Secrets Manager only during **first-run key generation**.
When the configured secret is empty, the host calls `Initialize` with
`generate_new`. The host stores the returned envelope with
`secretsmanager:PutSecretValue`. When a secret contains an envelope, the host
calls `Initialize` with `existing_key`. The host does not call `PutSecretValue`.

Remove `secretsmanager:PutSecretValue` permission after bootstrap because the
long-running host proxy is untrusted. Authorize write access for the bootstrap run
only. Confirm that the host stored the key. Then use a runtime role with
read-only access. Use two least-privilege IAM policies. Scope both policies to
the validator secret ARN. The KMS key policy allows `Decrypt` and
`GenerateDataKey` only for requests with valid recipient attestation.

**Bootstrap policy (first run only).** Attach the bootstrap policy to a dedicated
bootstrap role. Alternatively, attach the bootstrap policy to the runtime role
only for the first key-generation run. The bootstrap policy permits
`GetSecretValue` and `PutSecretValue` on the specified validator secret.

> **Example only. Replace the account ID and secret name with your own values.**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SecretsManagerValidatorKeyBootstrap",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:GetSecretValue",
        "secretsmanager:PutSecretValue"
      ],
      "Resource": "arn:aws:secretsmanager:us-east-1:000000000000:secret:arc-chain/dev/validator-1/key-*"
    }
  ]
}
```

**Runtime policy (steady-state).** After bootstrap completes, the host runs under this policy. It is identical to the bootstrap policy except that the Secrets Manager statement drops `PutSecretValue`, leaving read-only access.

> **Example only — replace the placeholders as above.**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SecretsManagerValidatorKeyRuntime",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:GetSecretValue"
      ],
      "Resource": "arn:aws:secretsmanager:us-east-1:000000000000:secret:arc-chain/dev/validator-1/key-*"
    }
  ]
}
```

The trailing `-*` on the secret ARN is required because Secrets Manager appends a random 6-character suffix to each secret's full ARN.

#### Bootstrap-to-runtime permission lifecycle

Perform these steps once per validator secret, in order. The goal is to leave the long-running host with read-only Secrets Manager access.

1. **Bootstrap run.** Deploy the signer under the bootstrap policy. On the
   first run, the empty secret causes the host to call
   `Initialize(generate_new)`. The host writes the returned wrapped key with
   `PutSecretValue`.
2. **Confirm the wrapped key was stored.** Before removing write access, verify the secret now holds a non-empty value — for example, `aws secretsmanager get-secret-value --secret-id arc-chain/dev/validator-1/key --query SecretString --output text` returns the base64 envelope. Do not proceed until this succeeds.
3. **Switch to the runtime role.** Move the host to the runtime policy (drop `PutSecretValue`), and **invalidate the bootstrap access**: remove, expire, or explicitly revoke the bootstrap role/session so its write permission can no longer be assumed.
4. **Verify write access is gone.** Under the runtime role, confirm `secretsmanager:PutSecretValue` on the validator secret returns `AccessDenied` (for example, a `put-secret-value` call is rejected). A successful denial confirms a compromised host proxy can no longer overwrite or evict the recoverable validator key.

If the secret contains a key, the host loads the key. The host does not call
`PutSecretValue`. Restarts and redeployments under the runtime role do not need
write access.

#### Wiring it up

Once the resources above exist, point the signer at them by setting:

- `APP_PROVIDER_AWSKMS_ARNS` — the KMS key ARN (or comma-separated list for multi-region)
- `APP_SERVICE_SIGNER_KEYID` — the Secrets Manager secret name or ARN

See [Common Production Settings](#common-production-settings) below for the settings most commonly needed in production.

### Common Production Settings

The service uses [Viper](https://github.com/spf13/viper) for configuration management with the following precedence (highest to lowest):

1. Environment variables
2. Configuration file
3. Default values

Application settings loaded through Viper use the `APP_` prefix. Nested keys use
underscores in environment variable names. For example,
`provider.awskms.arns` maps to `APP_PROVIDER_AWSKMS_ARNS`. The production build
applies its security policy after Viper loads the settings. This policy enables
Nitro, sets the VSOCK CID and ports, and disables LocalStack. In the production
build, `APP_ENV=stg` is only a deployment label. The environment label does not
select runtime behavior. The production AWS client ignores configured endpoint
overrides. Standard observability variables configure the host only. The
launcher does not send these variables to the EIF.

The production images do not set a default AWS Region. Set `AWS_REGION` before
you start the signer. You can also set the region in a standard AWS shared
configuration file. The host reads the region from the AWS configuration.
During initialization, the host sends the region to the enclave. The production
endpoint policy ignores endpoint overrides. The AWS client continues to use the
region.

The production launcher does not set `APP_PUBLIC_SERVER_PORT`. The packaged
production configuration file sets the default port to `10340`. Set
`APP_PUBLIC_SERVER_PORT` to use a different port.

```bash
# Required - AWS configuration
export AWS_REGION=us-east-1
export APP_PROVIDER_AWSKMS_ARNS=arn:aws:kms:us-east-1:000000000000:key/EXAMPLE-KEY-ID-1234-5678
# APP_SERVICE_SIGNER_KEYID accepts either the secret name or its full ARN.
export APP_SERVICE_SIGNER_KEYID=arc-chain/dev/validator-1/key

# Enclave configuration
# Only signer-dev uses ENABLE_ENCLAVE. The production launcher always starts Nitro.
# A host binary with the prod build tag uses VSOCK CID 16 and port 10350.
# APP_PROVIDER_ENCLAVE_NITROENCLAVE_CID and
# APP_PROVIDER_ENCLAVE_NITROENCLAVE_PORT cannot change this target.

# Service configuration
export APP_PUBLIC_SERVER_PORT=10340
export APP_PUBLIC_SERVER_TLS_ENABLED=true
export APP_PUBLIC_SERVER_TLS_CERT=/etc/tls/server.crt
export APP_PUBLIC_SERVER_TLS_KEY=/etc/tls/server.key
# Optional mTLS client authentication. Enable only after Malachite and every
# health probe using port 10340 have trusted client certificates.
# export APP_PUBLIC_SERVER_TLS_CLIENTAUTH_ENABLED=true
# export APP_PUBLIC_SERVER_TLS_CLIENTAUTH_CA=/etc/tls/client-ca.crt
export APP_PROFILER_ENABLED=false

# Host observability (optional)
# Traces use the standard OpenTelemetry endpoint variable.
export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4317
export DD_AGENT_HOST=localhost
export DD_SERVICE=arc-signer
export DD_ENV=prod

# Prometheus metrics (optional, disabled by default)
export APP_METRICS_PROMETHEUS_ENABLED=true
export APP_METRICS_PROMETHEUS_HOST=0.0.0.0
export APP_METRICS_PROMETHEUS_PORT=9090
export APP_METRICS_PROMETHEUS_PATH=/metrics
```

`APP_PROVIDER_SECRETS_LOCALSTACK_REGION` is a development/LocalStack setting. It is not the production AWS region selector. The public gRPC listener is plaintext by default. The server certificate settings enable server-authenticated TLS. Client authentication also requires certificates from the configured client CA. Startup fails when TLS is disabled or when the CA path is missing, unreadable, empty, or contains invalid PEM-encoded X.509 certificates. The application checks that the client certificate comes from this CA. The client CA must issue certificates only to authorized Malachite workloads.

The version 2 `Sign` method requires a stable `replica_name` in each request. The caller supplies this name. The host uses it as the replica identity. When client authentication is enabled, the host compares the full name with one absolute URI SAN in the verified client certificate. The host logs a warning and continues the request when the certificate has no usable URI SAN, has more than one URI SAN, or has a different URI SAN. This check does not prove that the caller owns the name. Certificate renewal and pod restart do not change the identity when the request keeps the same name. This identity does not prove write-ahead log continuity. A validator must restore its write-ahead log before it resumes signing with the same name.

The watermark table defaults to `watermarks`; `provider.dynamodb.tableName`
selects a different table for all watermark, lease, and session operations.
The repository uses the region
and credentials from the host AWS configuration. The validator public key in
lowercase hexadecimal form identifies the repository. Each validator uses one
aggregate item containing all four watermark kinds, a version, and the owner of
the highest height. The repository reads that item consistently at startup and
caches it. Each new signature uses a version-conditional write. A failed
condition returns the current item, which replaces the cache before retry. The
repository refreshes with a consistent read before it refuses a request. An
identical retry keeps the watermarks and owner unchanged, but it increments the
version with a conditional write. This makes cross-kind vote ordering and
height ownership part of the same durable decision.

The runtime role needs `dynamodb:GetItem`, `dynamodb:UpdateItem`, and
`dynamodb:DeleteItem` on the table ARN. DeleteItem removes a matching session
record on graceful lease release. The role does not need permission to create
or delete tables.

Before upgrading from namespace items, stop all signer hosts for each validator.
Confirm that each legacy tuple and message hash is valid. Every existing owner
attribute must contain a valid replica name. All items at the greatest height
must have the same non-empty owner. Correct ambiguous or malformed data through
an authorized operator procedure before starting the new release. The first
accepted request creates the aggregate item. Do not mix legacy and aggregate
writers, or roll back to the legacy writer after migration.

Operators must use the existing gRPC server metrics for version 2 method
results and latency. Operators must use DynamoDB service metrics for repository
health and latency. Operators must not alarm on every conditional-check
failure. These failures are expected when concurrent writers race on the
aggregate version; the repository retries from the current item returned by
the failed conditional write. A sustained high rate can indicate unexpected
writer contention. The version 2 service writes
structured logs for repository failures. The runtime has no custom counters
for watermark results or watermark latency.

Client authentication covers every service on the public listener, including the gRPC health service. Before enabling it, configure Malachite and every health probe that uses port 10340 to present a trusted client certificate. Roll out the client identity and probe support before requiring client certificates on the server; otherwise the fail-closed handshake will make signing and health checks unavailable. This setting does not authenticate callers of the enclave's port 10350 TCP/VSOCK API.

Example config file (`configs/app.yaml`):

```yaml
provider:
  awskms:
    arns: arn:aws:kms:us-east-1:000000000000:key/EXAMPLE-KEY-ID-1234-5678

service:
  signer:
    keyId: arc-chain/dev/validator-1/key
```

Environment variables override config file values.

### Metrics

The signer exposes two complementary metric paths:

- **Datadog (statsd)** — API latency metrics, always initialized (see `metrics.statsd`).
- **Prometheus** — a scrape endpoint that surfaces gRPC server and runtime metrics. **Disabled by default**; enable via the `metrics.prometheus` block:

```yaml
metrics:
  prometheus:
    enabled: true
    host: 0.0.0.0
    port: 9090
    path: /metrics
```

Prometheus instrumentation is centralized in a [go-grpc-middleware](https://github.com/grpc-ecosystem/go-grpc-middleware) unary server interceptor on the public gRPC server — there are no hand-written per-handler counters. When enabled, the service serves the registry over HTTP at `host:port` + `path` (default `0.0.0.0:9090/metrics`).

Exposed series:

| Metric | Type | Notable labels |
| --- | --- | --- |
| `grpc_server_handled_total` | counter | `grpc_method`, `grpc_code`, `grpc_service`, `grpc_type` |
| `grpc_server_started_total` | counter | `grpc_method`, `grpc_service`, `grpc_type` |
| `grpc_server_handling_seconds` | histogram | `grpc_method`, `grpc_service`, `grpc_type` |
| `grpc_server_msg_received_total` / `grpc_server_msg_sent_total` | counter | `grpc_method`, `grpc_service`, `grpc_type` |
| `go_*` (e.g. `go_goroutines`) | gauge/counter | Go runtime collector |
| `process_*` (e.g. `process_resident_memory_bytes`) | gauge/counter | process collector |

All gRPC method/code combinations are pre-seeded to `0` at startup (`InitializeMetrics`), so counters appear before the first request. Example scrape config:

```yaml
scrape_configs:
  - job_name: arc-remote-signer
    metrics_path: /metrics
    static_configs:
      - targets: ['<signer-host>:9090']
```

### Production Deployment Notes

- Deployment model: 1-to-1 sidecar architecture
- External API port: `10340`
- Enclave operations remain inside Nitro Enclave boundary

When running the image directly with Docker, the host must have Nitro Enclaves
enabled and enough CPU and memory configured in the Nitro Enclaves allocator.
Pass `/dev/nitro_enclaves` into the container and use a seccomp profile that
allows `AF_VSOCK` (the smoke test uses `--security-opt seccomp=unconfined`).
Expose port `10340` with normal Docker port publishing or host networking; host
networking is not itself a Nitro Enclaves requirement.

On Kubernetes, request the Nitro Enclaves device resource and sufficient
hugepage memory for the configured enclave size. The production docker-arc
deployment requests one `aws.ec2.nitro/nitro_enclaves` device and 4 GiB of
1 GiB hugepages. Its seccomp policy must also allow `AF_VSOCK`; regular pod
networking can expose port `10340`, so `hostNetwork` is not required.

Deployment scripts in `docker/`:

- `run.sh`
- `run_proxy.sh`
- `run_enclave.sh`

## API Reference

### Protocol Buffers

- SignerService version 1 (public): `proto/arc/signer/v1/signer.proto`
- SignerService version 2 (public): `proto/arc/signer/v2/signer.proto`
- EnclaveService (internal): `proto/arc/enclave/v1/enclave.proto`

### Supported Algorithms

- Ed25519 (default)
- BLS12-381 (optional)

### Key Operations

**SignerService** (public, port 10340):

| Method | Request | Response |
|--------|---------|----------|
| `PublicKey` | _(empty)_ | `public_key`, `attestation_document` |
| Version 1 `Sign` | `message bytes` | `signature bytes` |
| Version 2 `Sign` | `message bytes`, signing metadata | `signature bytes` |

**EnclaveService** (internal, port 10350 over TCP in dev/CI or VSOCK in Nitro production):

| Method | Request | Response |
|--------|---------|----------|
| `Initialize` | AWS credentials, KMS key ARNs, LocalStack selector, key source | `public_key`, `attestation_document`, optional `secret_envelope` |
| `GenerateKey` | `algorithm` | Returns `FAILED_PRECONDITION` |
| `GetPublicKey` | _(empty)_ | `public_key`, `attestation_document` |
| `SignMessage` | `message`, optional signing metadata | `signature` |

`secret_envelope` is the wrapped key:
`{ algorithm, kms_encrypted_data_key, encrypted_private_key, nonce }`.
`Initialize(generate_new)` makes the `secret_envelope`. The host stores it in
Secrets Manager.
On a later startup, the host supplies it to `Initialize(existing_key)`.

### Error Handling

| Code | Meaning | Common Causes |
|------|---------|---------------|
| `OK (0)` | Success | — |
| `INVALID_ARGUMENT (3)` | Bad request | Missing or malformed payload, invalid watermark candidate for version 2, unknown algorithm |
| `PERMISSION_DENIED (7)` | KMS rejected the request | Invalid IAM/KMS permissions or attestation policy mismatch |
| `FAILED_PRECONDITION (9)` | Preconditions failed | KMS provider not ready or version 2 watermark violation |
| `ABORTED (10)` | A different replica owns that height | Version 2 owner conflict |
| `OUT_OF_RANGE (11)` | Tuple is below the watermark | The version 2 request contains a tuple below the current watermark |
| `INTERNAL (13)` | Server error | Repository failure, corrupt or indeterminate watermark state, key recovery failure, signing failure |
| `UNAVAILABLE (14)` | Dependency unavailable | Enclave transport failure, retryable KMS failure, or expired public key attestation |

Secrets Manager is accessed during service initialization. Its failures prevent startup rather than returning a public signer RPC status.

The caller-visible messages for version 2 are stable. See
[Watermark Version 2 Signing Contract](specs/watermark-v2-signing-contract.md#host-enforcement).
An owner conflict returns `ABORTED` with `other node signed`. This refusal is
ADR-0007 `OtherNodeSigned`. The caller must handle this refusal as a signing
refusal. It must not handle the refusal as a repository failure.
If the service returns an indeterminate watermark result, the caller must retry
the same request without changes. If the service reports corrupt watermark
state, an operator must investigate the stored state before requests continue.

## Troubleshooting

### Common Issues

Service fails with enclave connection error:

- Verify enclave is running: `nitro-cli describe-enclaves`
- Verify that the enclave CID is `16`
- Inspect enclave logs: `nitro-cli console --enclave-id <id>`

Unexpected signing latency:

- Startup `Initialize` recovers or generates the enclave key.
- Steady-state signing does not call KMS or Secrets Manager.
- Signer initialization calls NSM in Nitro mode. A background task calls NSM again before the public key attestation certificate expires.
- For sustained latency, inspect traces and enclave logs. When `APP_PROFILER_ENABLED=true`, inspect the Datadog continuous profiler output

AWS permission errors:

- Verify IAM role permissions for KMS/Secrets Manager
- Verify region and target resource IDs

Proto mismatch issues:

- Regenerate protos: `make proto`
- Rebuild host/enclave binaries

### Debugging

For enclave-focused debugging:

- `nitro-cli console --enclave-id <id>`
- `nitro-cli describe-enclaves`
