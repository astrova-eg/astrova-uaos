<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use DateTimeImmutable;
use DateTimeZone;
use UniversalAgentOS\Research\Models\ConflictRecord;
use UniversalAgentOS\Research\Models\ExtractedClaim;
use UniversalAgentOS\Research\Models\SourceDefinition;

/**
 * Deterministic contradiction detection engine identifying genuine and contextual disputes across research claims.
 */
class ConflictDetector
{
    private ConflictLinguisticAnalyzer $analyzer;

    public function __construct(?ConflictLinguisticAnalyzer $analyzer = null)
    {
        $this->analyzer = $analyzer ?? new ConflictLinguisticAnalyzer();
    }

    /**
     * @param array<int, ExtractedClaim> $claims
     * @param array<string, SourceDefinition> $sourcesById
     * @param array<string, mixed> $claimContexts
     * @return array<int, ConflictRecord>
     */
    public function detectConflicts(array $claims, array $sourcesById = [], array $claimContexts = []): array
    {
        $conflicts = [];
        $count = count($claims);
        $now = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s\Z');
        $conflictIndex = 1;

        for ($i = 0; $i < $count; $i++) {
            for ($j = $i + 1; $j < $count; $j++) {
                $conflict = $this->evaluatePair($claims[$i], $claims[$j], $conflictIndex, $now, $sourcesById, $claimContexts);
                if ($conflict !== null) {
                    $conflicts[] = $conflict;
                    $conflictIndex++;
                }
            }
        }

        return $conflicts;
    }

    /**
     * @param array<string, SourceDefinition> $sourcesById
     * @param array<string, mixed> $claimContexts
     */
    private function evaluatePair(
        ExtractedClaim $claimA,
        ExtractedClaim $claimB,
        int $index,
        string $timestamp,
        array $sourcesById,
        array $claimContexts
    ): ?ConflictRecord {
        $contextA = $claimContexts[$claimA->claimId] ?? [];
        $contextB = $claimContexts[$claimB->claimId] ?? [];

        $subject = $this->analyzer->extractSharedSubject($claimA, $claimB, $contextA, $contextB);
        if ($subject === null || !$this->analyzer->hasSemanticOpposition($claimA->statement, $claimB->statement)) {
            return null;
        }

        $type = $this->analyzer->classifyContradictionType($claimA, $claimB, $contextA, $contextB);
        $description = sprintf(
            "Dispute detected on '%s' between claim %s ('%s') and claim %s ('%s'). Classified as %s.",
            $subject,
            $claimA->claimId,
            substr($claimA->statement, 0, 60),
            $claimB->claimId,
            substr($claimB->statement, 0, 60),
            $type
        );

        return new ConflictRecord(
            conflictId: sprintf('CNF-%s-%03d', date('Ymd'), $index),
            claimA: $claimA,
            claimB: $claimB,
            contradictionType: $type,
            targetSubject: $subject,
            isCritical: $this->analyzer->isCriticalSubject($subject, $claimA->statement, $claimB->statement),
            description: $description,
            detectedAt: $timestamp,
            sourceA: $this->resolveSourceForClaim($claimA, $sourcesById),
            sourceB: $this->resolveSourceForClaim($claimB, $sourcesById)
        );
    }

    /**
     * @param array<string, SourceDefinition> $sourcesById
     */
    private function resolveSourceForClaim(ExtractedClaim $claim, array $sourcesById): ?SourceDefinition
    {
        $firstSourceId = $claim->citations[0]['source_id'] ?? null;
        return ($firstSourceId !== null && isset($sourcesById[$firstSourceId])) ? $sourcesById[$firstSourceId] : null;
    }
}
