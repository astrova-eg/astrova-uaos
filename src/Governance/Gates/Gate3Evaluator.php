<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Gates;

use UniversalAgentOS\Contracts\SodPolicyInterface;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;

/**
 * Gate 3 Evaluator: enforces independent architecture reviewer Separation of Duties and Gate 4 readiness (REM-D-02).
 */
final class Gate3Evaluator extends AbstractGateEvaluator
{
    public function __construct(private readonly SodPolicyInterface $sodPolicy)
    {
    }

    public function gateIndex(): int
    {
        return 3;
    }

    public function requiredPreviousGate(): ?int
    {
        return 2;
    }

    public function evaluate(GateEvaluationContext $context): GateCertificate
    {
        $authorizer = trim((string)($context->inputs['authorizer_id'] ?? ''));
        if ($authorizer === '') {
            return $this->buildCertificate($context, false, ['reason' => 'Independent Gate 3 authorizer_id is required'], 'AUTHORIZER_REQUIRED');
        }
        if (strcasecmp($authorizer, $context->agentId) === 0) {
            return $this->buildCertificate($context, false, ['reason' => 'Creator cannot approve own architecture gate'], 'SOD_SELF_REVIEW', $authorizer);
        }

        $priorActors = is_array($context->inputs['prior_actors'] ?? null)
            ? $context->inputs['prior_actors']
            : ['architect' => [$context->agentId]];

        try {
            $this->sodPolicy->assertAllowed($context->taskId, $context->runId, $authorizer, 'REVIEW_ARCHITECTURE', $priorActors);
        } catch (\Throwable $e) {
            return $this->buildCertificate($context, false, ['error' => $e->getMessage()], 'SOD_VIOLATION', $authorizer);
        }

        if (($context->inputs['gate4_required'] ?? false) === true && trim((string)($context->gate4Token ?? '')) === '') {
            return $this->buildCertificate($context, false, ['reason' => 'Gate 4 token required for declared high-risk operations'], 'GATE4_TOKEN_MISSING', $authorizer);
        }

        $this->sodPolicy->recordParticipation($context->taskId, $context->runId, $authorizer, 'REVIEW_ARCHITECTURE');
        return $this->buildCertificate($context, true, ['authorizer_id' => $authorizer, 'sod_verified' => true], null, $authorizer);
    }
}
