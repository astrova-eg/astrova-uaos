<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Models\ComparisonReport;

/**
 * Evaluates candidate criteria without fabricated values and applies 4-stage deterministic tie-breakers (REM-D-01).
 */
final class CandidateComparisonScorer
{
    /** @param array<string, mixed> $ev @param array<string, float> $weights @param array<string, mixed> $profile @return array<string, mixed> */
    public function evaluateCandidate(string $name, array $ev, array $weights, array $profile): array
    {
        [$scores, $breakdown, $pros, $cons, $refs, $evCount, $verifiedFactCnt, $incomparable] = [[], [], [], [], [], 0, 0, null];
        foreach ($weights as $crit => $w) {
            $data = $ev[$crit] ?? null;
            if ($data === null) {
                $breakdown[$crit] = ['nature' => TechnologyComparisonEngine::NATURE_UNAVAILABLE, 'score' => null, 'detail' => 'No verified evidence provided for this criterion.'];
                continue;
            }
            $score = isset($data['score']) ? (float)$data['score'] : null;
            $nature = (string)($data['nature'] ?? TechnologyComparisonEngine::NATURE_SOURCED_CLAIM);
            if ($score !== null) {
                $scores[$crit] = $score;
                $evCount++;
                if ($nature === TechnologyComparisonEngine::NATURE_VERIFIED_FACT) { $verifiedFactCnt++; }
            }
            $claimRefs = (array)($data['evidence_references'] ?? []);
            $breakdown[$crit] = ['nature' => $nature, 'score' => $score, 'detail' => (string)($data['detail'] ?? ''), 'references' => $claimRefs];
            foreach ($claimRefs as $r) { $refs[] = $r; }
            foreach ((array)($data['pros'] ?? []) as $p) { $pros[] = (string)$p; }
            foreach ((array)($data['cons'] ?? []) as $c) { $cons[] = (string)$c; }
        }
        if (!empty($profile['php_version']) && isset($ev['php_min_version']) && version_compare((string)$profile['php_version'], (string)$ev['php_min_version'], '<')) {
            $incomparable = "Candidate '{$name}' requires PHP {$ev['php_min_version']}, which exceeds active target {$profile['php_version']}.";
        }
        $weighted = null;
        if ($scores !== []) {
            [$sumS, $sumW] = [0.0, 0.0];
            foreach ($scores as $crit => $val) { $w = $weights[$crit] ?? 0.0; $sumS += $val * $w; $sumW += $w; }
            if ($sumW > 0.0) { $weighted = round($sumS / $sumW, 4); }
        }
        $mean = $scores !== [] ? round(array_sum($scores) / count($scores), 4) : 0.0;
        return [
            'evidence_count' => $evCount, 'incomparable_reason' => $incomparable,
            'evaluation' => ['scores' => $scores, 'criterion_breakdown' => $breakdown, 'weighted_score' => $weighted, 'mean_score' => $mean, 'verified_fact_count' => $verifiedFactCnt, 'pros' => array_values(array_unique($pros)), 'cons' => array_values(array_unique($cons)), 'evidence_references' => array_values(array_unique($refs))],
        ];
    }

    /** @param array<int, string> $candidates @param array<string, array<string, mixed>> $evaluations @return array<string, mixed> */
    public function buildRecommendation(array $candidates, array $evaluations, string $status): array
    {
        if ($status !== ComparisonReport::STATUS_COMPLETE) {
            return ['selected' => null, 'rationale' => "Cannot recommend candidate due to status '{$status}'.", 'rejected_alternatives' => array_map(static fn (string $c): array => ['name' => $c, 'rejection_reason' => 'Comparison inconclusive'], $candidates)];
        }
        $scored = array_values(array_filter($candidates, static fn (string $c): bool => ($evaluations[$c]['weighted_score'] ?? null) !== null));
        if ($scored === []) {
            return ['selected' => null, 'rationale' => 'Inconclusive: No candidate achieved verifiable score.', 'rejected_alternatives' => []];
        }
        // Deterministic 4-stage tie-breakers: weighted score -> fewer cons -> verified fact count -> mean score -> candidate name
        usort($scored, static function (string $a, string $b) use ($evaluations): int {
            $ea = $evaluations[$a]; $eb = $evaluations[$b];
            return ($eb['weighted_score'] <=> $ea['weighted_score'])
                ?: (count($ea['cons']) <=> count($eb['cons']))
                ?: ($eb['verified_fact_count'] <=> $ea['verified_fact_count'])
                ?: ($eb['mean_score'] <=> $ea['mean_score'])
                ?: strcmp($a, $b);
        });
        $best = $scored[0];
        $bestScore = $evaluations[$best]['weighted_score'];
        $rejected = [];
        foreach ($candidates as $c) {
            if ($c !== $best) {
                $sc = $evaluations[$c]['weighted_score'] ?? 'unscored';
                $rejected[] = ['name' => $c, 'rejection_reason' => "Ranked below {$best} ({$bestScore}) based on verified evidence & tie-breakers (score: {$sc})."];
            }
        }
        return ['selected' => $best, 'rationale' => "Candidate '{$best}' selected deterministically with verified score {$bestScore}.", 'rejected_alternatives' => $rejected];
    }
}
