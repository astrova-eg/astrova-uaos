<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use UniversalAgentOS\Research\Models\ComparisonReport;

/**
 * Multi-criteria technology comparison engine with zero fabricated criteria scores (REM-D-01).
 */
class TechnologyComparisonEngine
{
    public const CRITERIA_SECURITY_POSTURE = 'security_posture';
    public const CRITERIA_UPSTREAM_STABILITY = 'upstream_stability';
    public const CRITERIA_TARGET_COMPATIBILITY = 'target_compatibility';
    public const CRITERIA_MAINTENANCE_ACTIVITY = 'maintenance_activity';
    public const CRITERIA_RELEASE_MATURITY = 'release_maturity';
    public const CRITERIA_PERFORMANCE = 'performance_characteristics';
    public const CRITERIA_SCALABILITY = 'scalability';
    public const CRITERIA_DEVELOPER_EXPERIENCE = 'developer_experience';
    public const CRITERIA_DOCUMENTATION_QUALITY = 'documentation_quality';
    public const CRITERIA_ECOSYSTEM_COMMUNITY = 'ecosystem_community';
    public const CRITERIA_SOFTWARE_LICENSING = 'software_licensing';
    public const CRITERIA_OPERATIONAL_COMPLEXITY = 'operational_complexity';
    public const CRITERIA_SUSTAINABILITY = 'long_term_sustainability';
    public const CRITERIA_VENDOR_LOCK_IN = 'vendor_lock_in';
    public const CRITERIA_MIGRATION_COSTS = 'migration_upgrade_costs';
    public const CRITERIA_TCO = 'total_cost_of_ownership';
    public const CRITERIA_PROJECT_CONSTRAINTS = 'project_constraints';
    public const ALL_CRITERIA = [self::CRITERIA_SECURITY_POSTURE, self::CRITERIA_UPSTREAM_STABILITY, self::CRITERIA_TARGET_COMPATIBILITY, self::CRITERIA_MAINTENANCE_ACTIVITY, self::CRITERIA_RELEASE_MATURITY, self::CRITERIA_PERFORMANCE, self::CRITERIA_SCALABILITY, self::CRITERIA_DEVELOPER_EXPERIENCE, self::CRITERIA_DOCUMENTATION_QUALITY, self::CRITERIA_ECOSYSTEM_COMMUNITY, self::CRITERIA_SOFTWARE_LICENSING, self::CRITERIA_OPERATIONAL_COMPLEXITY, self::CRITERIA_SUSTAINABILITY, self::CRITERIA_VENDOR_LOCK_IN, self::CRITERIA_MIGRATION_COSTS, self::CRITERIA_TCO, self::CRITERIA_PROJECT_CONSTRAINTS];

    public const NATURE_VERIFIED_FACT = 'VERIFIED_FACT';
    public const NATURE_SOURCED_CLAIM = 'SOURCED_CLAIM';
    public const NATURE_ASSUMPTION = 'ASSUMPTION';
    public const NATURE_UNAVAILABLE = 'UNAVAILABLE';

    public function __construct(private readonly CandidateComparisonScorer $scorer = new CandidateComparisonScorer())
    {
    }

    /** @param array<int, string> $candidates @param array<string, array<string, mixed>> $evidenceByCandidate @param array<string, float> $criteriaWeights @param array<string, mixed> $activeProfile */
    public function compare(string $comparisonId, string $domain, array $candidates, array $evidenceByCandidate, array $criteriaWeights = [], array $activeProfile = []): ComparisonReport
    {
        if (count($candidates) < 2) { throw new InvalidArgumentException('Technology comparison mandates at least 2 candidates.'); }
        $now = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s\Z');
        $weights = $this->normalizeWeights($criteriaWeights);
        [$evaluations, $totalEvidence, $incomparable, $limitations] = [[], 0, [], []];

        foreach ($candidates as $candidate) {
            $res = $this->scorer->evaluateCandidate($candidate, $evidenceByCandidate[$candidate] ?? [], $weights, $activeProfile);
            $evaluations[$candidate] = $res['evaluation'];
            $totalEvidence += $res['evidence_count'];
            if ($res['incomparable_reason'] !== null) { $incomparable[] = $res['incomparable_reason']; }
        }
        $status = ComparisonReport::STATUS_COMPLETE;
        if ($incomparable !== []) {
            $status = ComparisonReport::STATUS_INCOMPARABLE_ALTERNATIVES;
            $limitations[] = 'Incomparable candidates detected: ' . implode('; ', $incomparable);
        } elseif ($totalEvidence === 0) {
            $status = ComparisonReport::STATUS_INSUFFICIENT_EVIDENCE;
            $limitations[] = 'Insufficient evidence: Zero verified claims available across candidates. No scores fabricated.';
        }
        $recommendation = $this->scorer->buildRecommendation($candidates, $evaluations, $status);
        return new ComparisonReport($comparisonId, $domain, $now, $candidates, $weights, $evaluations, $recommendation, array_values(array_unique($limitations)), $status);
    }

    /** @param array<string, float> $weights @return array<string, float> */
    private function normalizeWeights(array $weights): array
    {
        if ($weights === []) {
            return [self::CRITERIA_SECURITY_POSTURE => 0.25, self::CRITERIA_TARGET_COMPATIBILITY => 0.25, self::CRITERIA_PERFORMANCE => 0.20, self::CRITERIA_OPERATIONAL_COMPLEXITY => 0.15, self::CRITERIA_MAINTENANCE_ACTIVITY => 0.15];
        }
        $sum = array_sum($weights);
        if ($sum <= 0.0) { throw new InvalidArgumentException('Sum of criteria weights must be greater than zero.'); }
        $normalized = [];
        foreach ($weights as $k => $v) {
            if ($v < 0.0) { throw new InvalidArgumentException("Weight for '{$k}' cannot be negative: {$v}"); }
            $normalized[$k] = round($v / $sum, 4);
        }
        return $normalized;
    }
}
