<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Persisted Gate 0-5 evaluation certificate stored in uaos_gate_certificates.
 */
readonly class GateCertificate
{
    /**
     * @param array<string, string> $prerequisiteCertHashes
     * @param array<string, mixed> $details
     */
    public function __construct(
        public string $certificateId,
        public string $runId,
        public int $gateIndex,
        public string $decision,
        public string $certHashSha256,
        public string $issuedAtUtc,
        public array $prerequisiteCertHashes = [],
        public ?string $authorizerId = null,
        public array $details = [],
        public ?string $failureCode = null
    ) {
    }

    public function isPassed(): bool
    {
        return $this->decision === 'PASS';
    }
}
