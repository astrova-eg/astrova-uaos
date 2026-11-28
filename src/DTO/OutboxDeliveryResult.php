<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Outcome of dispatching one queued transactional audit outbox event.
 */
readonly class OutboxDeliveryResult
{
    public function __construct(
        public string $outboxEventId,
        public bool $delivered,
        public string $outboxStatus,
        public ?int $auditSeq = null,
        public ?string $auditEntryHash = null,
        public ?string $anchorReceiptHash = null,
        public ?string $errorCode = null,
        public int $attemptCount = 0
    ) {
    }
}
