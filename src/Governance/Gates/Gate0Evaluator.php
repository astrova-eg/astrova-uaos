<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Gates;

use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;
use UniversalAgentOS\Research\Contracts\Gate0ClearanceVerifierInterface;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;

/**
 * Gate 0 Evaluator: enforces execution context validity, audit anchor integrity, and RDEI clearance (REM-D-02).
 */
final class Gate0Evaluator extends AbstractGateEvaluator
{
    public function __construct(
        private readonly ?Gate0ClearanceVerifierInterface $clearanceVerifier = null,
        private readonly ?AuditTrustAnchorInterface $trustAnchor = null
    ) {
    }

    public function gateIndex(): int
    {
        return 0;
    }

    public function requiredPreviousGate(): ?int
    {
        return null;
    }

    public function evaluate(GateEvaluationContext $context): GateCertificate
    {
        if (trim($context->runId) === '' || trim($context->taskId) === '' || trim($context->agentId) === '' || strtoupper($context->agentId) === 'A01') {
            return $this->buildCertificate($context, false, ['agent_id' => $context->agentId], 'INVALID_EXECUTION_CONTEXT');
        }

        $anchorVerified = false;
        if ($this->trustAnchor !== null && ($context->inputs['check_anchor'] ?? true) !== false) {
            try {
                $report = $this->trustAnchor->verifyAnchoredHistory($context->runId);
                if (!$report->valid) {
                    return $this->buildCertificate($context, false, ['anchor_findings' => $report->findings], $report->failureCode ?? 'AUDIT_ANCHOR_INVALID');
                }
                $anchorVerified = true;
            } catch (\Throwable $e) {
                return $this->buildCertificate($context, false, ['error' => $e->getMessage()], 'AUDIT_ANCHOR_UNAVAILABLE');
            }
        }

        $clearance = $context->inputs['research_clearance'] ?? null;
        if ($clearance instanceof Gate0ClearanceResult) {
            if ($clearance->isPassed() || $clearance->status === Gate0ClearanceResult::STATUS_EXEMPT) {
                return $this->buildCertificate($context, true, ['clearance_status' => $clearance->status, 'anchor_verified' => $anchorVerified]);
            }
            return $this->buildCertificate($context, false, ['violations' => $clearance->violations], 'RESEARCH_GATE0_BLOCKED');
        }

        if ($this->clearanceVerifier !== null) {
            $res = $this->clearanceVerifier->verifyClearance($context->taskId);
            if ($res->isPassed() || $res->status === Gate0ClearanceResult::STATUS_EXEMPT) {
                return $this->buildCertificate($context, true, ['clearance_status' => $res->status, 'anchor_verified' => $anchorVerified]);
            }
            return $this->buildCertificate($context, false, ['violations' => $res->violations], 'RESEARCH_GATE0_BLOCKED');
        }

        if (($context->inputs['research_depth'] ?? '') === 'L0' && ($context->inputs['l0_exempt_verified'] ?? false) === true) {
            return $this->buildCertificate($context, true, ['clearance_status' => 'EXEMPT_L0', 'anchor_verified' => $anchorVerified]);
        }

        return $this->buildCertificate($context, false, ['reason' => 'No verified Gate 0 research clearance or L0 exemption provided.'], 'RESEARCH_CLEARANCE_MISSING');
    }
}
