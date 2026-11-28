<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Gates;

use UniversalAgentOS\Contracts\GovernanceRuleCheckerInterface;
use UniversalAgentOS\Contracts\SodPolicyInterface;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;

/**
 * Gate 2 Evaluator: enforces structural governance rules, host decoupling, bounded atomic plan scope, and reviewer SoD.
 */
final class Gate2Evaluator extends AbstractGateEvaluator
{
    public function __construct(
        private readonly GovernanceRuleCheckerInterface $governanceChecker,
        private readonly ?SodPolicyInterface $sodPolicy = null,
        private readonly int $maxFilesPerTask = 10
    ) {
    }

    public function gateIndex(): int
    {
        return 2;
    }

    public function requiredPreviousGate(): ?int
    {
        return 1;
    }

    public function evaluate(GateEvaluationContext $context): GateCertificate
    {
        $report = $this->governanceChecker->checkAll($context->projectRoot);
        if (!$report->passed || $report->couplingViolations !== []) {
            return $this->buildCertificate(
                $context,
                false,
                ['violations' => $report->violations, 'coupling_violations' => $report->couplingViolations],
                'GOVERNANCE_RULE_VIOLATION'
            );
        }

        $planTasks = $context->inputs['plan_tasks'] ?? null;
        if (is_array($planTasks)) {
            foreach ($planTasks as $idx => $task) {
                $files = is_array($task) ? (array)($task['files'] ?? []) : [];
                $taskId = is_array($task) ? trim((string)($task['id'] ?? '')) : '';
                if ($taskId === '' || $files === [] || count($files) > $this->maxFilesPerTask) {
                    return $this->buildCertificate($context, false, ['task_index' => $idx, 'file_count' => count($files), 'max' => $this->maxFilesPerTask], 'ATOMIC_PLAN_BOUND_EXCEEDED');
                }
            }
        } elseif (($context->inputs['require_plan_tasks'] ?? false) === true) {
            return $this->buildCertificate($context, false, ['reason' => 'plan_tasks missing'], 'PLAN_TASKS_MISSING');
        }

        $authorizer = isset($context->inputs['authorizer_id']) && is_string($context->inputs['authorizer_id']) ? trim($context->inputs['authorizer_id']) : null;
        if ($authorizer !== null && $authorizer !== '') {
            if (strcasecmp($authorizer, $context->agentId) === 0) {
                return $this->buildCertificate($context, false, ['reason' => 'Creator cannot review own plan'], 'SOD_SELF_REVIEW', $authorizer);
            }
            if ($this->sodPolicy !== null) {
                try {
                    $this->sodPolicy->assertAllowed($context->taskId, $context->runId, $authorizer, 'REVIEW_PLAN', ['plan_author' => [$context->agentId]]);
                } catch (\Throwable $e) {
                    return $this->buildCertificate($context, false, ['error' => $e->getMessage()], 'SOD_VIOLATION', $authorizer);
                }
            }
        }

        return $this->buildCertificate($context, true, ['files_scanned' => $report->filesScanned, 'plan_task_count' => is_array($planTasks) ? count($planTasks) : 0], null, $authorizer);
    }
}
