<?php

declare(strict_types=1);

namespace UniversalAgentOS\Verification;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\GateCoordinatorInterface;
use UniversalAgentOS\Contracts\ProcessRunnerInterface;
use UniversalAgentOS\Contracts\VerificationRunnerInterface;
use UniversalAgentOS\DTO\VerificationPlan;
use UniversalAgentOS\DTO\VerificationSuiteSummary;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Exceptions\VerificationException;

/**
 * Orchestrates Section 19 verification categories via CommandPolicy, ProcessRunner, Gate 3 check, and SQLite evidence (REM-D-04).
 */
final class VerificationRunner implements VerificationRunnerInterface
{
    public function __construct(
        private readonly CategoryCommandResolver $commandResolver,
        private readonly ProcessRunnerInterface $processRunner,
        private readonly VerificationOutputParser $parser,
        private readonly VerificationRunRepository $repository,
        private readonly ?GateCoordinatorInterface $gateCoordinator = null,
        private readonly ?AuditLogWriterInterface $auditWriter = null
    ) {
    }

    public function runSuite(string $runId, VerificationPlan $plan): VerificationSuiteSummary
    {
        if ($plan->categories === []) {
            throw new VerificationException('VerificationPlan must declare at least one category [VERIFICATION_FAILED].');
        }
        if ($this->gateCoordinator !== null) {
            try {
                $this->gateCoordinator->requireClearedThrough(3, $runId);
            } catch (GovernanceViolationException $e) {
                throw new VerificationException('Pre-verification Gate 0-3 clearance missing: ' . $e->getMessage(), 0, $e);
            }
        }

        $results = [];
        $failures = [];
        foreach ($plan->categories as $category) {
            $verId = 'VER-' . gmdate('YmdHis') . '-' . substr(bin2hex(random_bytes(4)), 0, 8);
            try {
                $cmd = $this->commandResolver->resolve($category, $plan);
                $proc = $this->processRunner->run($cmd, $plan->perCategoryTimeoutMs, $runId);
                $res = $this->parser->parse($category, $proc, $verId, $runId);
            } catch (GovernanceViolationException $e) {
                $this->auditWriter?->appendEvent($runId, 'VERIFICATION_BLOCKED_BY_POLICY', ['category' => $category->value, 'error' => $e->getMessage()]);
                throw new VerificationException("Verification category {$category->value} blocked by CommandPolicy [VERIFICATION_FAILED]: {$e->getMessage()}", 0, $e);
            }

            $this->repository->save($res);
            $results[] = $res;
            $this->auditWriter?->appendEvent($runId, 'VERIFICATION_CATEGORY_COMPLETED', [
                'verification_id' => $res->verificationId,
                'category' => $category->value,
                'status' => $res->status,
                'passed_count' => $res->passedCount,
                'failed_count' => $res->failedCount,
                'skipped_count' => $res->skippedCount,
                'stdout_sha256' => $res->stdoutSha256,
            ]);

            if (!$res->passed()) {
                $failures[] = "{$category->value}: " . ($res->reasonCode ?? 'FAILED');
                throw new VerificationException("Category {$category->value} failed ({$res->reasonCode}) [VERIFICATION_FAILED].");
            }
        }

        return new VerificationSuiteSummary($runId, true, $results, $failures);
    }
}
