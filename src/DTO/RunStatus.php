<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Live runner status snapshot returned over IPC without giving dev_submitter direct SQLite access.
 */
readonly class RunStatus
{
    /**
     * @param array<string, mixed> $details
     */
    public function __construct(
        public string $runId,
        public string $taskId,
        public string $lifecycleState,
        public int $stage,
        public ?int $exitCode = null,
        public ?string $auditConfirmationState = null,
        public ?string $errorCode = null,
        public array $details = []
    ) {
    }
}
