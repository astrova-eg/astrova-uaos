<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\AuditEvent;

/**
 * Independent hash-chain verifier detecting tampering, truncation, or insertion (REM-F-01).
 */
interface AuditChainVerifierInterface
{
    /**
     * Recomputes the SHA-256 hash chain for a run log from seq=0..N.
     *
     * @throws \UniversalAgentOS\Exceptions\AuditTamperException
     */
    public function verifyRunLog(
        string $runId,
        ?AuditCheckpointReceipt $anchorReceipt = null
    ): AnchorConsistencyReport;

    /**
     * Searches a verified run log for an event carrying the given idempotency key.
     */
    public function findEventByIdempotencyKey(string $runId, string $idempotencyKey): ?AuditEvent;

    /**
     * Verifies an anchor receipt's Ed25519 signature and key validity at issuance time.
     *
     * @throws \UniversalAgentOS\Exceptions\AuditTamperException
     */
    public function verifyReceiptSignature(AuditCheckpointReceipt $receipt): void;
}
