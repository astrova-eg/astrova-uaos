<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Immutable evidence record for one executed VerificationCategory (REM-D-04).
 */
readonly class VerificationRunResult
{
    public function __construct(
        public string $verificationId,
        public string $runId,
        public VerificationCategory $category,
        public string $status,
        public int $passedCount,
        public int $failedCount,
        public int $skippedCount,
        public int $exitCode,
        public string $stdoutSha256,
        public string $redactedSnippet,
        public int $durationMs,
        public string $executedAtUtc,
        public ?string $reasonCode = null
    ) {
    }

    public function passed(): bool
    {
        return $this->status === 'PASSED'
            && $this->exitCode === 0
            && $this->failedCount === 0
            && $this->skippedCount === 0
            && $this->passedCount > 0;
    }
}
