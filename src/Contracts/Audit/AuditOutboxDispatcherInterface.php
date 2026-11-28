<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Audit;

use UniversalAgentOS\DTO\OutboxBatchReport;
use UniversalAgentOS\DTO\OutboxDeliveryResult;

/**
 * Lease-safe transactional audit outbox dispatcher delivering events idempotently (REM-H-02).
 */
interface AuditOutboxDispatcherInterface
{
    public function dispatchEvent(string $outboxEventId): OutboxDeliveryResult;

    public function dispatchPendingBatch(int $limit = 50): OutboxBatchReport;
}
