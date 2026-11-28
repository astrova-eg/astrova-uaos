<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Gates;

use UniversalAgentOS\Contracts\SodPolicyInterface;
use UniversalAgentOS\Contracts\SpecificationCheckerInterface;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;

/**
 * Gate 1 Evaluator: enforces specification verification, canonical registries, and optional reviewer SoD (REM-D-02).
 */
final class Gate1Evaluator extends AbstractGateEvaluator
{
    public function __construct(
        private readonly SpecificationCheckerInterface $specChecker,
        private readonly ?SodPolicyInterface $sodPolicy = null
    ) {
    }

    public function gateIndex(): int
    {
        return 1;
    }

    public function requiredPreviousGate(): ?int
    {
        return 0;
    }

    public function evaluate(GateEvaluationContext $context): GateCertificate
    {
        $spec = $context->inputs['specification'] ?? null;
        if (!is_array($spec)) {
            return $this->buildCertificate($context, false, ['reason' => 'specification payload missing'], 'SPECIFICATION_MISSING');
        }

        $specResult = $this->specChecker->verifySpecification($spec);
        $registryResult = $this->specChecker->checkAll();
        if (!($specResult['passed'] ?? false) || !($registryResult['passed'] ?? false)) {
            return $this->buildCertificate(
                $context,
                false,
                ['spec_findings' => $specResult['findings'] ?? [], 'registry_findings' => $registryResult['findings'] ?? []],
                'SPECIFICATION_INVALID'
            );
        }

        $authorizer = isset($context->inputs['authorizer_id']) && is_string($context->inputs['authorizer_id'])
            ? trim($context->inputs['authorizer_id'])
            : null;
        if ($authorizer !== null && $authorizer !== '') {
            if (strcasecmp($authorizer, $context->agentId) === 0) {
                return $this->buildCertificate($context, false, ['reason' => 'Creator cannot self-review specification'], 'SOD_SELF_REVIEW', $authorizer);
            }
            if ($this->sodPolicy !== null) {
                try {
                    $this->sodPolicy->assertAllowed($context->taskId, $context->runId, $authorizer, 'REVIEW_SPEC', ['author' => [$context->agentId]]);
                } catch (\Throwable $e) {
                    return $this->buildCertificate($context, false, ['error' => $e->getMessage()], 'SOD_VIOLATION', $authorizer);
                }
            }
        }

        return $this->buildCertificate($context, true, ['spec_checks' => count($specResult['findings'] ?? []), 'registry_passed' => true], null, $authorizer);
    }
}
