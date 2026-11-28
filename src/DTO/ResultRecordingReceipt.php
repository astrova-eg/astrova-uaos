<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Auditable receipt returned by AdapterInterface::recordResult() under the transactional outbox pattern.
 */
readonly class ResultRecordingReceipt
{
    public function __construct(
        public ResultRecordingStatus $status,
        public string $runId,
        public string $taskId,
        public ?string $outboxEventId,
        public string $idempotencyKey,
        public string $resultDigestSha256,
        public ?int $auditSeq = null,
        public ?string $auditEntryHash = null,
        public ?string $anchorReceiptHash = null,
        public int $attemptCount = 0,
        public string $recordedAtUtc = '',
        public ?string $failureReasonCode = null
    ) {
    }

    public function isFullyAudited(): bool
    {
        return $this->status === ResultRecordingStatus::PERSISTED_AUDIT_CONFIRMED;
    }

    public function isResultDurable(): bool
    {
        return $this->status !== ResultRecordingStatus::PERSISTENCE_FAILED;
    }

    public function requiresRetry(): bool
    {
        return $this->status === ResultRecordingStatus::PERSISTED_AUDIT_PENDING
            || $this->status === ResultRecordingStatus::AUDIT_DELIVERY_FAILED_RETRYABLE;
    }
}
