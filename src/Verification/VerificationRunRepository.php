<?php

declare(strict_types=1);

namespace UniversalAgentOS\Verification;

use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\VerificationRunResult;

/**
 * Persistence facade delegating uaos_verification_runs storage cleanly to unified TaskRunRepositoryInterface (REM-D-04).
 */
final class VerificationRunRepository
{
    public function __construct(private readonly TaskRunRepositoryInterface $taskRuns)
    {
    }

    public function save(VerificationRunResult $result): void
    {
        $this->taskRuns->saveVerificationResult($result);
    }

    /** @return array<int, VerificationRunResult> */
    public function findByRunId(string $runId): array
    {
        return $this->taskRuns->findVerificationResults($runId);
    }
}
