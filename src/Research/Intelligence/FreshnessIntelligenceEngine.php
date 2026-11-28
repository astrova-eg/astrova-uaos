<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Contracts\FreshnessEvaluatorInterface;
use UniversalAgentOS\Research\Models\FreshnessEvaluationResult;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Models\TimestampValidator;
use UniversalAgentOS\Research\Models\TrustPolicyConfiguration;

/**
 * Deterministic freshness evaluator using explicit reference_time_utc, 1e-4 fixed-point bands, and binary64 exp() (REM-D-01).
 */
class FreshnessIntelligenceEngine implements FreshnessEvaluatorInterface
{
    public function __construct(private readonly TrustPolicyConfiguration $policy = new TrustPolicyConfiguration())
    {
    }

    public function evaluateFreshness(?string $timestamp, ?SourceDefinition $source = null, array $context = []): FreshnessEvaluationResult
    {
        $now = isset($context['reference_time']) && is_int($context['reference_time']) ? $context['reference_time'] : time();
        $evalAt = gmdate('Y-m-d\TH:i:s\Z', $now);
        $ttl = $this->resolveEffectiveTtlHours($source, $context);

        if ($timestamp === null || trim($timestamp) === '') {
            return new FreshnessEvaluationResult(0.0, FreshnessEvaluationResult::STATE_UNVERIFIED, $ttl, 0.0, $evalAt, null, null, ['UNVERIFIED_TIMESTAMP: Missing timestamp scores 0.00.']);
        }
        if (!TimestampValidator::isValid($timestamp) || ($epoch = strtotime($timestamp)) === false) {
            return new FreshnessEvaluationResult(0.0, FreshnessEvaluationResult::STATE_INVALID, $ttl, 0.0, $evalAt, $timestamp, null, ["UNVERIFIED_TIMESTAMP: Malformed timestamp '{$timestamp}' scores 0.00."]);
        }
        if ($epoch > $now + 300) {
            return new FreshnessEvaluationResult(0.0, FreshnessEvaluationResult::STATE_INVALID, $ttl, 0.0, $evalAt, $timestamp, null, ["UNVERIFIED_TIMESTAMP: Future timestamp '{$timestamp}' (> ref + 300s) scores 0.00."]);
        }

        $ageSeconds = max(0, $now - $epoch);
        $ageHours = round($ageSeconds / 3600.0, 4);
        $expiresAt = gmdate('Y-m-d\TH:i:s\Z', $epoch + ($ttl * 3600));
        $ratio = $ttl > 0 ? ($ageSeconds / ($ttl * 3600.0)) : 999.0;

        if ($ratio <= 0.75) {
            [$state, $scaled] = [FreshnessEvaluationResult::STATE_CURRENT, 10000];
            $reason = "CURRENT ({$ageHours}h / TTL {$ttl}h)";
        } elseif ($ratio <= 1.0) {
            $state = FreshnessEvaluationResult::STATE_AGING;
            $scaled = 10000 - (int)round(1500.0 * (($ratio - 0.75) / 0.25), 0, PHP_ROUND_HALF_UP);
            $reason = "AGING ({$ageHours}h / TTL {$ttl}h)";
        } elseif ($ratio <= 2.0) {
            $state = FreshnessEvaluationResult::STATE_STALE;
            $scaled = 8500 - (int)round(3500.0 * ($ratio - 1.0), 0, PHP_ROUND_HALF_UP);
            $reason = "STALE ({$ageHours}h exceeds TTL {$ttl}h)";
        } else {
            // Documented IEEE-754 binary64 exp() curve bounded >= 0.05 (500 scaled), cleanly distinguished from 0.00 unverified
            $state = FreshnessEvaluationResult::STATE_EXPIRED;
            $scaled = max(500, (int)round(5000.0 * exp(-0.5 * ($ratio - 2.0)), 0, PHP_ROUND_HALF_UP));
            $reason = "EXPIRED ({$ageHours}h exceeds 2x TTL {$ttl}h)";
        }

        return new FreshnessEvaluationResult($scaled / 10000.0, $state, $ttl, round($ageHours, 2), $evalAt, $timestamp, $expiresAt, [$reason]);
    }

    public function resolveEffectiveTtlHours(?SourceDefinition $source = null, array $context = []): int
    {
        if (isset($context['ttl_override']) && is_int($context['ttl_override'])) {
            return max(0, $context['ttl_override']);
        }
        $domain = (string)($context['domain'] ?? ($source?->domains[0] ?? 'A'));
        $domainTtl = $this->policy->getDomainTtl($domain, 168);
        if ($source !== null && isset($source->freshnessPolicy['max_cache_ttl_hours']) && is_int($source->freshnessPolicy['max_cache_ttl_hours'])) {
            $srcTtl = max(1, $source->freshnessPolicy['max_cache_ttl_hours']);
            return in_array(strtoupper($domain), ['B', 'C'], true) ? min($domainTtl, $srcTtl) : $srcTtl;
        }
        return $domainTtl;
    }
}
