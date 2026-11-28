<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Captured outcome of isolated non-shell child execution via ProcessRunnerInterface.
 */
readonly class ProcessExecutionResult
{
    public function __construct(
        public int $exitCode,
        public string $stdout,
        public string $stderr,
        public int $durationMs,
        public bool $timedOut = false,
        public ?string $terminationReason = null,
        public ?int $pid = null
    ) {
    }

    public function isSuccess(): bool
    {
        return !$this->timedOut && $this->exitCode === 0;
    }
}
