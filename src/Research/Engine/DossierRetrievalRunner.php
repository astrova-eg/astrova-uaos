<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Engine;

use Throwable;
use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Research\Contracts\SourceEligibilityEvaluatorInterface;
use UniversalAgentOS\Research\Extraction\EvidenceExtractor;
use UniversalAgentOS\Research\Intelligence\ConflictDetector;
use UniversalAgentOS\Research\Intelligence\ConflictResolver;
use UniversalAgentOS\Research\Models\ExtractedClaim;
use UniversalAgentOS\Research\Models\ResearchRequest;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Parsing\DocumentProcessorPipeline;
use UniversalAgentOS\Research\Retrieval\RetrievalManager;

/**
 * Executes eligible source retrieval, parsing, claim extraction, and conflict resolution for ResearchOrchestrator.
 */
final class DossierRetrievalRunner
{
    public function __construct(
        private readonly SourceEligibilityEvaluatorInterface $eligibilityEvaluator,
        private readonly DocumentProcessorPipeline $documentPipeline,
        private readonly EvidenceExtractor $evidenceExtractor,
        private readonly ConflictDetector $conflictDetector,
        private readonly ConflictResolver $conflictResolver,
        private readonly ?EvidenceCollectorInterface $evidenceCollector = null
    ) {
    }

    /** @return array{sources: array<int, array<string, mixed>>, claims: array<int, ExtractedClaim>} */
    public function executeRetrieval(?RetrievalManager $retrievalManager, ResearchRequest $request): array
    {
        if ($retrievalManager === null) {
            return ['sources' => [], 'claims' => []];
        }
        [$sources, $claims] = [[], []];
        $targets = $request->targetTechnologies !== [] ? $request->targetTechnologies : ['core'];
        $opts = (array)($request->metadata['retrieval_options'] ?? []);
        unset($opts['skip_eligibility_check']);

        foreach ($targets as $target) {
            foreach ((array)($request->metadata['sources'] ?? []) as $src) {
                if (!$src instanceof SourceDefinition) { continue; }
                $dec = $this->eligibilityEvaluator->evaluateEligibility($src);
                if (!$dec->isEligible) {
                    $sources[] = array_merge($src->toArray(), ['is_eligible' => false, 'lifecycle_state' => $dec->status]);
                    $this->evidenceCollector?->recordEvent('RETRIEVAL_BLOCKED_INELIGIBLE', "rdei://source/{$src->sourceId}", 'BLOCKED', ['status' => $dec->status]);
                    continue;
                }
                try {
                    $payload = $retrievalManager->retrieve($target, $src, $opts);
                    $sources[] = array_merge($src->toArray(), ['is_eligible' => true, 'lifecycle_state' => strtoupper($src->status)]);
                    $parsed = $this->documentPipeline->process((string)($payload['content'] ?? ''), 'markdown');
                    foreach ($this->evidenceExtractor->extractClaims($parsed, $src) as $claim) { $claims[] = $claim; }
                } catch (Throwable $e) {
                    $this->evidenceCollector?->recordEvent('RETRIEVAL_ERROR', "rdei://target/{$target}", 'FLAGGED', ['error' => $e->getMessage()]);
                }
            }
        }
        return ['sources' => $sources, 'claims' => $claims];
    }

    /** @param array<int, ExtractedClaim> $claims @param array<string, mixed> $activeProfile @return array<int, array<string, mixed>> */
    public function resolveConflicts(array $claims, array $activeProfile): array
    {
        if (count($claims) < 2) {
            return [];
        }
        $out = [];
        foreach ($this->conflictDetector->detectConflicts($claims) as $cf) {
            $dec = $this->conflictResolver->resolveConflict($cf, $activeProfile);
            $out[] = ['conflict_id' => $cf->conflictId, 'is_critical' => $cf->isCritical, 'description' => $cf->description, 'contradiction_type' => $cf->contradictionType, 'resolution_status' => $dec->status, 'blocks_gate_0' => $dec->blocksGate0, 'rationale' => $dec->rationale];
        }
        return $out;
    }
}
