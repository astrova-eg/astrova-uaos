<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Accepted runner submission ticket bound to IPC request ID and lifecycle state.
 */
readonly class RunTicket
{
    public function __construct(
        public string $runId,
        public string $taskId,
        public string $requestId,
        public string $status,
        public string $acceptedAtUtc
    ) {
    }
}
