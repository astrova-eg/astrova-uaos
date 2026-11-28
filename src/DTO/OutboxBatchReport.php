<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Aggregate metrics for a pending transactional audit outbox dispatch batch.
 */
readonly class OutboxBatchReport
{
    /**
     * @param array<int, OutboxDeliveryResult> $results
     */
    public function __construct(
        public int $claimedCount,
        public int $confirmedCount,
        public int $retryableFailedCount,
        public int $hardLockedCount,
        public array $results = []
    ) {
    }
}
