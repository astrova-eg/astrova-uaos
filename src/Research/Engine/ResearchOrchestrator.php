<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Engine;

use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Research\Contracts\DossierRepositoryInterface;
use UniversalAgentOS\Research\Contracts\Gate0ClearanceVerifierInterface;
use UniversalAgentOS\Research\Contracts\ResearchEngineInterface;
use UniversalAgentOS\Research\Contracts\SourceEligibilityEvaluatorInterface;
use UniversalAgentOS\Research\Extraction\EvidenceExtractor;
use UniversalAgentOS\Research\Intelligence\ConflictDetector;
use UniversalAgentOS\Research\Intelligence\ConflictResolver;
use UniversalAgentOS\Research\Intelligence\DomainIntelligenceEngine;
use UniversalAgentOS\Research\Intelligence\SourceEligibilityEvaluator;
use UniversalAgentOS\Research\Intelligence\TechnologyComparisonEngine;
use UniversalAgentOS\Research\Models\DepthProfile;
use UniversalAgentOS\Research\Models\DossierIntegrityCodec;
use UniversalAgentOS\Research\Models\ExtractedClaim;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Research\Models\ResearchDossier;
use UniversalAgentOS\Research\Models\ResearchRequest;
use UniversalAgentOS\Research\Parsing\DocumentProcessorPipeline;
use UniversalAgentOS\Research\Repository\ResearchDossierRepository;
use UniversalAgentOS\Research\Retrieval\RetrievalManager;

/**
 * Primary coordinator executing end-to-end RDEI research with real eligibility gates & zero fabricated scores (REM-D-01).
 */
class ResearchOrchestrator implements ResearchEngineInterface
{
    private DossierRepositoryInterface $dossierRepository;
    private Gate0ClearanceVerifierInterface $clearanceVerifier;
    private DomainIntelligenceEngine $domainEngine;
    private ?RetrievalManager $retrievalManager;
    private TechnologyComparisonEngine $comparisonEngine;
    private DossierClaimEvidenceMapper $evidenceMapper;
    private DossierRetrievalRunner $retrievalRunner;

    public function __construct(
        private PathResolverInterface $pathResolver,
        ?DossierRepositoryInterface $dossierRepository = null,
        ?Gate0ClearanceVerifierInterface $clearanceVerifier = null,
        ?ResearchDepthSelector $depthSelector = null,
        ?DomainIntelligenceEngine $domainEngine = null,
        ?RetrievalManager $retrievalManager = null,
        ?DocumentProcessorPipeline $documentPipeline = null,
        ?EvidenceExtractor $evidenceExtractor = null,
        ?TechnologyComparisonEngine $comparisonEngine = null,
        ?ConflictDetector $conflictDetector = null,
        ?ConflictResolver $conflictResolver = null,
        private ?EvidenceCollectorInterface $evidenceCollector = null,
        ?SourceEligibilityEvaluatorInterface $eligibilityEvaluator = null
    ) {
        $this->dossierRepository = $dossierRepository ?? new ResearchDossierRepository($pathResolver);
        $this->clearanceVerifier = $clearanceVerifier ?? new Gate0ClearanceVerifier($this->dossierRepository, $pathResolver, $this->evidenceCollector);
        $this->domainEngine = $domainEngine ?? new DomainIntelligenceEngine();
        $this->retrievalManager = $retrievalManager;
        $this->comparisonEngine = $comparisonEngine ?? new TechnologyComparisonEngine();
        $this->evidenceMapper = new DossierClaimEvidenceMapper();
        $this->retrievalRunner = new DossierRetrievalRunner(
            $eligibilityEvaluator ?? new SourceEligibilityEvaluator(),
            $documentPipeline ?? new DocumentProcessorPipeline(),
            $evidenceExtractor ?? new EvidenceExtractor(),
            $conflictDetector ?? new ConflictDetector(),
            $conflictResolver ?? new ConflictResolver(),
            $this->evidenceCollector
        );
    }

    public function conductResearch(ResearchRequest $request): ResearchDossier
    {
        $depth = $request->depth;
        $this->evidenceCollector?->recordEvent('RESEARCH_INITIATED', "rdei://tasks/{$request->taskId}", 'PERMITTED', ['task_id' => $request->taskId, 'depth' => $depth->level, 'stage' => $request->stage, 'target_domains' => $request->targetDomains]);
        if ($depth->level === DepthProfile::LEVEL_L0) { return $this->assembleAndPersistL0Dossier($request); }

        $strategy = $this->domainEngine->resolveMultiDomainStrategy($request->targetDomains);
        $retrieval = $this->retrievalRunner->executeRetrieval($this->retrievalManager, $request);
        $matrices = $this->resolveComparisons($request, $depth, $retrieval['claims']);
        $conflicts = $this->retrievalRunner->resolveConflicts($retrieval['claims'], $request->activeProfile);
        $manifest = DossierIntegrityCodec::buildReproducibilityManifest(['task_id' => $request->taskId, 'domains' => $request->targetDomains, 'depth' => $depth->level]);

        $sealed = (new ResearchDossier(
            dossierId: 'DOS-' . gmdate('Ymd') . '-' . substr(bin2hex(random_bytes(4)), 0, 8),
            taskId: $request->taskId,
            projectIdentity: (string)($request->activeProfile['project_name'] ?? 'Universal Core'),
            researchDepth: $depth->level,
            researchedAt: gmdate('Y-m-d\TH:i:s\Z'),
            expiresAt: gmdate('Y-m-d\TH:i:s\Z', time() + ((int)($strategy['minimum_ttl_hours'] ?? 168) * 3600)),
            sourcesConsulted: $retrieval['sources'],
            claims: $retrieval['claims'],
            conflictsDetected: $conflicts,
            comparisonMatrices: $matrices,
            gate0Status: ResearchDossier::GATE_STATUS_BLOCKED,
            reproducibilityManifest: $manifest
        ))->seal();
        $this->dossierRepository->save($sealed);

        $clearance = $this->clearanceVerifier->evaluateDossier($sealed, $depth);
        if ($clearance->isPassed()) {
            $passed = $sealed->withGate0Status(ResearchDossier::GATE_STATUS_PASSED)->seal();
            $this->dossierRepository->save($passed);
            return $passed;
        }
        return $sealed;
    }

    public function getValidDossier(string $researchId): ?ResearchDossier
    {
        $d = $this->dossierRepository->get($researchId);
        return ($d === null || $d->isExpired() || !$d->verifyIntegrity()) ? null : $d;
    }

    public function verifyClearance(string $taskId): Gate0ClearanceResult { return $this->clearanceVerifier->verifyClearance($taskId); }

    private function assembleAndPersistL0Dossier(ResearchRequest $request): ResearchDossier
    {
        $d = (new ResearchDossier('DOS-' . gmdate('Ymd') . '-' . substr(bin2hex(random_bytes(4)), 0, 8), $request->taskId, (string)($request->activeProfile['project_name'] ?? 'Universal Core'), DepthProfile::LEVEL_L0, gmdate('Y-m-d\TH:i:s\Z'), gmdate('Y-m-d\TH:i:s\Z', time() + 2592000), gate0Status: ResearchDossier::GATE_STATUS_EXEMPT, reproducibilityManifest: DossierIntegrityCodec::buildReproducibilityManifest(['task_id' => $request->taskId, 'depth' => 'L0'])))->seal();
        $this->dossierRepository->save($d);
        return $d;
    }

    /** @param array<int, ExtractedClaim> $claims @return array<int, array<string, mixed>> */
    private function resolveComparisons(ResearchRequest $request, DepthProfile $depth, array $claims): array
    {
        if (!$depth->requiresTradeoffMatrix && count($request->targetTechnologies) < 2) { return []; }
        $candidates = count($request->targetTechnologies) >= 2 ? $request->targetTechnologies : ['solution_a', 'solution_b'];
        $evidence = $this->evidenceMapper->mapForCandidates($candidates, $claims, $request->metadata);
        return [$this->comparisonEngine->compare('CMP-' . gmdate('Ymd') . '-' . substr(bin2hex(random_bytes(3)), 0, 6), $request->targetDomains[0] ?? 'general', $candidates, $evidence, [], $request->activeProfile)->toArray()];
    }
}
