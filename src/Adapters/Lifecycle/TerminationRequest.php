<?php

declare(strict_types=1);

namespace UniversalAgentOS\Adapters\Lifecycle;

/**
 * Immutable lifecycle termination intent shared across cancellation and timeout handlers (REM-H-03).
 */
final readonly class TerminationRequest
{
    public const MODE_CANCELLED = 'CANCELLED';
    public const MODE_FAILED_TIMEOUT = 'FAILED_TIMEOUT';

    public function __construct(
        public string $taskId,
        public string $mode,
        public string $reason,
        public int $timeoutSeconds = 0
    ) {
    }
}
