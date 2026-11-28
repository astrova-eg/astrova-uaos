<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;

/**
 * Stateful ordered Gate 0-5 coordinator preventing skipped or unanchored transitions.
 */
interface GateCoordinatorInterface
{
    public function registerEvaluator(GateEvaluatorInterface $evaluator): void;

    public function evaluateGate(int $gateIndex, GateEvaluationContext $context): GateCertificate;

    /**
     * @throws \UniversalAgentOS\Exceptions\GovernanceViolationException
     */
    public function requireClearedThrough(int $gateIndex, string $runId): void;

    /**
     * @return array<int, GateCertificate>
     */
    public function listCertificates(string $runId): array;
}
