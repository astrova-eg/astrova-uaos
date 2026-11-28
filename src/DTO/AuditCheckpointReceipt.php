<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Ed25519-signed UAOS-ANCHOR-RECEIPT-V1 issued exclusively by the isolated audit anchor daemon.
 */
readonly class AuditCheckpointReceipt
{
    public const VERSION = 'UAOS-ANCHOR-RECEIPT-V1';

    public function __construct(
        public string $version,
        public string $runId,
        public int $seq,
        public string $chainHeadHash,
        public string $requestId,
        public string $requestNonceEcho,
        public string $keyId,
        public int $issuedAtUtc,
        public string $signatureB64u,
        public bool $remoteReplicated = false,
        public ?string $remoteObjectKey = null,
        public ?string $receiptDigestSha256 = null
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toSignedPayloadArray(): array
    {
        return [
            'version' => $this->version,
            'run_id' => $this->runId,
            'seq' => $this->seq,
            'chain_head_hash' => $this->chainHeadHash,
            'request_id' => $this->requestId,
            'request_nonce_echo' => $this->requestNonceEcho,
            'key_id' => $this->keyId,
            'issued_at_utc' => $this->issuedAtUtc,
        ];
    }
}
