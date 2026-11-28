<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Authenticated task submission request forwarded from dev CLI/submitter to the runner daemon.
 */
readonly class RunSubmission
{
    /**
     * @param array<string, mixed> $inputs
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        public string $taskId,
        public string $taskPrompt,
        public string $agentId,
        public int $stage = 1,
        public array $inputs = [],
        public array $metadata = [],
        public ?string $gate4Token = null
    ) {
    }
}
