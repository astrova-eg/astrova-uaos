<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Gates;

use UniversalAgentOS\Contracts\GateCoordinatorInterface;
use UniversalAgentOS\Contracts\GateEvaluatorInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;
use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Stateful ordered Gate 0-5 coordinator backed by unified SQLite gate certificates (REM-D-02).
 */
final class GateCoordinator implements GateCoordinatorInterface
{
    /** @var array<int, GateEvaluatorInterface> */
    private array $evaluators = [];

    public function __construct(private readonly TaskRunRepositoryInterface $repository)
    {
    }

    public function registerEvaluator(GateEvaluatorInterface $evaluator): void
    {
        $this->evaluators[$evaluator->gateIndex()] = $evaluator;
    }

    public function evaluateGate(int $gateIndex, GateEvaluationContext $context): GateCertificate
    {
        $evaluator = $this->evaluators[$gateIndex] ?? null;
        if ($evaluator === null) {
            throw new GovernanceViolationException("No gate evaluator registered for Gate {$gateIndex}.");
        }

        $reqPrev = $evaluator->requiredPreviousGate();
        $priorCertificates = [];
        if ($reqPrev !== null) {
            for ($g = 0; $g <= $reqPrev; $g++) {
                $prevCert = $this->repository->findLatestPassedGateCertificate($context->runId, $g);
                if ($prevCert === null) {
                    $blocked = $this->buildBlockedCertificate($context->runId, $gateIndex, $g, $priorCertificates);
                    $this->repository->saveGateCertificate($blocked);
                    throw new GovernanceViolationException("Gate {$gateIndex} blocked: prerequisite Gate {$g} not cleared for run '{$context->runId}' (GATE_PREREQUISITE_MISSING).");
                }
                if ($g > 0) {
                    $expectedPrevHash = $priorCertificates[$g - 1]->certHashSha256;
                    if (($prevCert->prerequisiteCertHashes['gate_' . ($g - 1)] ?? '') !== $expectedPrevHash) {
                        throw new GovernanceViolationException("Gate {$gateIndex} blocked: Gate {$g} certificate chain hash mismatch.");
                    }
                }
                $priorCertificates[] = $prevCert;
            }
        }

        $enrichedContext = new GateEvaluationContext(
            $context->runId,
            $context->taskId,
            $context->stage,
            $context->agentId,
            $context->projectRoot,
            $context->inputs,
            $context->gate4Token,
            $priorCertificates
        );
        $certificate = $evaluator->evaluate($enrichedContext);
        $this->repository->saveGateCertificate($certificate);
        return $certificate;
    }

    public function requireClearedThrough(int $gateIndex, string $runId): void
    {
        $prevHash = null;
        for ($g = 0; $g <= $gateIndex; $g++) {
            $cert = $this->repository->findLatestPassedGateCertificate($runId, $g);
            if ($cert === null || !$cert->isPassed()) {
                throw new GovernanceViolationException("Run '{$runId}' has not cleared Gate {$g} (GATE_PREREQUISITE_MISSING).");
            }
            if ($prevHash !== null && ($cert->prerequisiteCertHashes['gate_' . ($g - 1)] ?? '') !== $prevHash) {
                throw new GovernanceViolationException("Run '{$runId}' Gate {$g} prerequisite hash linkage invalid.");
            }
            $prevHash = $cert->certHashSha256;
        }
    }

    public function listCertificates(string $runId): array
    {
        return $this->repository->listGateCertificates($runId);
    }

    /** @param array<int, GateCertificate> $priorCertificates */
    private function buildBlockedCertificate(string $runId, int $gateIndex, int $missingGate, array $priorCertificates): GateCertificate
    {
        $prereqs = [];
        foreach ($priorCertificates as $p) {
            $prereqs['gate_' . $p->gateIndex] = $p->certHashSha256;
        }
        $id = sprintf('GATE%d-BLK-%s-%s', $gateIndex, gmdate('YmdHis'), substr(bin2hex(random_bytes(4)), 0, 8));
        $issued = gmdate('Y-m-d\TH:i:s\Z');
        $hash = hash('sha256', json_encode(['certificate_id' => $id, 'run_id' => $runId, 'gate_index' => $gateIndex, 'decision' => 'FAIL', 'missing' => $missingGate, 'issued_at_utc' => $issued], JSON_THROW_ON_ERROR));

        return new GateCertificate($id, $runId, $gateIndex, 'FAIL', $hash, $issued, $prereqs, null, ['missing_gate' => $missingGate], 'GATE_PREREQUISITE_MISSING');
    }
}
