<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Gates;

use Throwable;
use UniversalAgentOS\Contracts\Audit\ResultAuditReconcilerInterface;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\Contracts\GovernanceRuleCheckerInterface;
use UniversalAgentOS\Contracts\SodPolicyInterface;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;
use UniversalAgentOS\DTO\VerificationCategory;

/**
 * Gate 5 Closure Evaluator: requires full non-skipped Section 19 verification, clean governance rules,
 * healthy anchor/WORM replication, clean outbox reconciliation, and Dept-M SoD sign-off (REM-D-03).
 */
final class Gate5ClosureEvaluator extends AbstractGateEvaluator
{
    public function __construct(
        private readonly Gate5EvidenceChecklist $checklist,
        private readonly GovernanceRuleCheckerInterface $governanceChecker,
        private readonly AuditTrustAnchorInterface $trustAnchor,
        private readonly SodPolicyInterface $sodPolicy,
        private readonly ?ResultAuditReconcilerInterface $reconciler = null,
        private readonly bool $requireRemoteWorm = true
    ) {
    }

    public function gateIndex(): int
    {
        return 5;
    }

    public function requiredPreviousGate(): ?int
    {
        return 4;
    }

    public function evaluate(GateEvaluationContext $context): GateCertificate
    {
        /** @var array<int, VerificationCategory> $reqCats */
        $reqCats = (array)($context->inputs['required_categories'] ?? []);
        $evCheck = $this->checklist->verifyComplete($context->runId, $reqCats);
        if (!$evCheck['passed']) {
            return $this->buildCertificate($context, false, ['checklist' => $evCheck], 'GATE5_VERIFICATION_INCOMPLETE');
        }

        $govReport = $this->governanceChecker->checkAll($context->projectRoot);
        if (!$govReport->passed || $govReport->couplingViolations !== []) {
            return $this->buildCertificate($context, false, ['violations' => $govReport->violations, 'coupling' => $govReport->couplingViolations], 'GATE5_GOVERNANCE_FAILED');
        }

        try {
            $anchor = $this->trustAnchor->verifyAnchoredHistory($context->runId);
        } catch (Throwable $e) {
            return $this->buildCertificate($context, false, ['error' => $e->getMessage()], 'GATE5_ANCHOR_UNAVAILABLE');
        }
        if (!$anchor->valid || $anchor->hasUnanchoredTail || ($this->requireRemoteWorm && !$anchor->remoteReplicated)) {
            return $this->buildCertificate($context, false, ['anchor_valid' => $anchor->valid, 'unanchored_tail' => $anchor->hasUnanchoredTail, 'worm' => $anchor->remoteReplicated], 'GATE5_ANCHOR_UNHEALTHY');
        }

        if ($this->reconciler !== null) {
            try {
                $rec = $this->reconciler->recoverAndReconcile($context->runId);
                if ($rec->hardLockedConflicts > 0 || $rec->requeuedPending > 0) {
                    return $this->buildCertificate($context, false, ['reclaimed' => $rec->reclaimedLeases, 'requeued' => $rec->requeuedPending], 'GATE5_OUTBOX_UNRECONCILED');
                }
            } catch (Throwable $e) {
                return $this->buildCertificate($context, false, ['error' => $e->getMessage()], 'GATE5_RECONCILIATION_CONFLICT');
            }
        }

        $authorizer = trim((string)($context->inputs['authorizer_id'] ?? ''));
        if ($authorizer === '') {
            return $this->buildCertificate($context, false, ['reason' => 'Tier-4 Dept-M authorizer_id required for Gate 5 closure'], 'AUTHORIZER_REQUIRED');
        }
        $priorActors = is_array($context->inputs['prior_actors'] ?? null) ? $context->inputs['prior_actors'] : ['executor' => [$context->agentId]];
        try {
            $this->sodPolicy->assertAllowed($context->taskId, $context->runId, $authorizer, 'audit_gate_5_closure', $priorActors);
        } catch (Throwable $e) {
            return $this->buildCertificate($context, false, ['error' => $e->getMessage()], 'GATE5_SOD_VIOLATION', $authorizer);
        }

        $this->sodPolicy->recordParticipation($context->taskId, $context->runId, $authorizer, 'audit_gate_5_closure');
        return $this->buildCertificate($context, true, ['verified_categories' => $evCheck['verified'], 'worm_replicated' => $anchor->remoteReplicated], null, $authorizer);
    }
}
