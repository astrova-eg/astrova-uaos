<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Engine;

use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Research\Contracts\DossierRepositoryInterface;
use UniversalAgentOS\Research\Contracts\Gate0ClearanceVerifierInterface;
use UniversalAgentOS\Research\Models\DepthProfile;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Research\Models\ResearchDossier;
use UniversalAgentOS\Research\Models\TimestampValidator;

/**
 * Authoritative Gate 0 Research Clearance coordinator removing silent L1 defaults (REM-D-01).
 */
class Gate0ClearanceVerifier implements Gate0ClearanceVerifierInterface
{
    public function __construct(
        private DossierRepositoryInterface $dossierRepository,
        private PathResolverInterface $pathResolver,
        private ?EvidenceCollectorInterface $evidenceCollector = null,
        private readonly Gate0VerdictEvaluator $verdictEvaluator = new Gate0VerdictEvaluator()
    ) {
    }

    public function verifyClearance(
        string $taskId,
        int $stage = 1,
        ?DepthProfile $requiredDepth = null,
        ?ResearchDossier $dossier = null,
        array $requiredDomains = []
    ): Gate0ClearanceResult {
        $targetDossier = $dossier ?? $this->dossierRepository->findByTaskId($taskId);
        if ($requiredDepth === null && $targetDossier === null) {
            return $this->recordGate0Telemetry(Gate0ClearanceResult::blocked($taskId, 'Gate 0 requires explicit DepthProfile or sealed ResearchDossier (silent L1 fallback removed).', ['Missing DepthProfile and dossier.'], operationalCondition: Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED));
        }
        $depth = $requiredDepth ?? DepthProfile::forLevel($targetDossier->researchDepth);

        if ($depth->level === DepthProfile::LEVEL_L0) {
            return $this->recordGate0Telemetry(Gate0ClearanceResult::exempt($taskId, 'Task research depth L0 requires no external evidence.'));
        }
        if (($exception = $this->loadApprovedException($taskId)) !== null) {
            $reason = 'Gate 0 exception authorized: ' . (string)($exception['justification'] ?? 'Administrative override');
            return $this->recordGate0Telemetry(Gate0ClearanceResult::exempt($taskId, $reason, $targetDossier?->dossierId, ['exception' => $exception]));
        }
        if ($targetDossier === null) {
            return $this->recordGate0Telemetry(Gate0ClearanceResult::blocked($taskId, "No research dossier found for task requiring depth {$depth->level}.", ["Missing required research dossier for depth {$depth->level}."], operationalCondition: Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED));
        }

        return $this->recordGate0Telemetry($this->evaluateDossier($targetDossier, $depth, $requiredDomains));
    }

    /** @param array<int, string> $requiredDomains */
    public function evaluateDossier(ResearchDossier $dossier, DepthProfile $requiredDepth, array $requiredDomains = []): Gate0ClearanceResult
    {
        return $this->verdictEvaluator->evaluate($dossier, $requiredDepth, $requiredDomains);
    }

    private function recordGate0Telemetry(Gate0ClearanceResult $decision): Gate0ClearanceResult
    {
        if ($this->evidenceCollector === null) { return $decision; }
        try {
            $this->evidenceCollector->recordGate0Decision($decision);
            return $decision;
        } catch (\Throwable $e) {
            $msg = $e->getMessage();
            if ($decision->isBlocked()) {
                return Gate0ClearanceResult::blocked($decision->taskId, $decision->reason . " [Telemetry failure: {$msg}]", array_merge($decision->violations, ["Telemetry recording failure: {$msg}"]), $decision->dossierId, $decision->dossierHash, $decision->operationalCondition, array_merge($decision->auditDetails, ['telemetry_exception' => $msg]));
            }
            return Gate0ClearanceResult::blocked($decision->taskId, "Gate 0 clearance blocked: Mandatory audit telemetry recording failed ({$msg}).", ["Mandatory audit telemetry recording failed: {$msg}"], $decision->dossierId, $decision->dossierHash, Gate0ClearanceResult::CONDITION_SECURITY_HOLD, array_merge($decision->auditDetails, ['original_decision' => $decision->status, 'telemetry_exception' => $msg]));
        }
    }

    /** @return array<string, mixed>|null */
    private function loadApprovedException(string $taskId): ?array
    {
        $file = $this->pathResolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'authorizations' . DIRECTORY_SEPARATOR . 'gate-0-exceptions.json';
        if (!is_file($file)) { return null; }
        $data = json_decode((string)file_get_contents($file), true);
        if (!is_array($data)) { return null; }
        foreach ((array)($data['exceptions'] ?? $data) as $ex) {
            if (!is_array($ex) || strcasecmp((string)($ex['task_id'] ?? ''), $taskId) !== 0) { continue; }
            if (trim((string)($ex['authorized_by'] ?? '')) === '') { return null; }
            $exp = (string)($ex['expiration_timestamp'] ?? '');
            if ($exp !== '' && ($ts = TimestampValidator::toTimestamp($exp)) !== null && time() > $ts) { return null; }
            return $ex;
        }
        return null;
    }
}
