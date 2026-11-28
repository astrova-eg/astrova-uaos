<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Engine;

use UniversalAgentOS\Research\Intelligence\TechnologyComparisonEngine;
use UniversalAgentOS\Research\Models\ExtractedClaim;

/**
 * Derives authentic comparison evidence strictly from extracted claims or explicit evidence inputs (REM-D-01).
 */
final class DossierClaimEvidenceMapper
{
    /**
     * @param array<int, string> $candidates
     * @param array<int, ExtractedClaim> $claims
     * @param array<string, mixed> $metadata
     * @return array<string, array<string, mixed>>
     */
    public function mapForCandidates(array $candidates, array $claims, array $metadata = []): array
    {
        $explicit = (array)($metadata['comparison_evidence'] ?? []);
        $mapped = [];
        foreach ($candidates as $cand) {
            if (isset($explicit[$cand]) && is_array($explicit[$cand])) {
                $mapped[$cand] = $explicit[$cand];
                continue;
            }
            $matching = array_values(array_filter($claims, static fn (ExtractedClaim $c): bool => str_contains(strtolower($c->statement), strtolower($cand))));
            if ($matching === []) {
                $mapped[$cand] = [];
                continue;
            }
            $avg = array_sum(array_map(static fn (ExtractedClaim $c): float => $c->confidenceScore, $matching)) / count($matching);
            $refs = [];
            foreach ($matching as $m) {
                foreach ($m->citations as $cite) { $refs[] = (string)($cite['source_id'] ?? $m->claimId); }
            }
            $mapped[$cand] = [
                TechnologyComparisonEngine::CRITERIA_TARGET_COMPATIBILITY => [
                    'score' => round($avg, 4),
                    'nature' => $matching[0]->isAuthoritative() ? TechnologyComparisonEngine::NATURE_VERIFIED_FACT : TechnologyComparisonEngine::NATURE_SOURCED_CLAIM,
                    'evidence_references' => array_values(array_unique($refs)),
                ],
            ];
        }
        return $mapped;
    }
}
