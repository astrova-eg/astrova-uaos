<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Contracts\FreshnessEvaluatorInterface;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Models\TrustEvaluationResult;
use UniversalAgentOS\Research\Models\TrustPolicyConfiguration;

/**
 * Evaluates source-level trust using 1e-4 integer fixed-point weights for TrustIntelligenceEngine (REM-D-01).
 */
final class SourceTrustEvaluator
{
    public function __construct(
        private readonly TrustPolicyConfiguration $policy,
        private readonly FreshnessEvaluatorInterface $freshnessEngine
    ) {
    }

    /** @param array<string, mixed> $context */
    public function evaluate(SourceDefinition $source, float $authScore, array $context = []): TrustEvaluationResult
    {
        $explanations = ['authority' => "Tier {$source->authorityTier} authority provides base authority score of {$authScore}."];
        $missing = [];
        $warnings = [];

        $eqScaled = 0;
        if (trim($source->classificationEvidence) !== '') { $eqScaled += 5000; } else { $missing[] = 'classification_evidence'; $warnings[] = 'Source lacks documentary classification evidence.'; }
        if (!empty($source->owner['institution_name'])) { $eqScaled += 5000; } else { $missing[] = 'owner_institution'; }
        $explanations['evidence_quality'] = 'Evidence quality scored ' . ($eqScaled / 10000.0) . ' based on institutional and classification backing.';

        $fresh = $this->freshnessEngine->evaluateFreshness($source->lastVerifiedAt, $source, $context);
        $explanations['freshness'] = "Freshness state is '{$fresh->state}' (score {$fresh->freshnessScore}).";
        if ($fresh->isExpired() || $fresh->isStale()) { $warnings[] = "Source evidence is {$fresh->state}."; }

        $verifScaled = $this->verificationScaled($source, $missing, $warnings);
        $explanations['verification_status'] = 'Access mechanisms verification status score: ' . ($verifScaled / 10000.0) . '.';

        $penScaled = 0;
        if ($source->status === SourceDefinition::STATUS_UNREACHABLE) { $penScaled = 5000; $warnings[] = 'Source is marked unreachable.'; }
        elseif ($source->status === SourceDefinition::STATUS_CREDENTIALS_MISSING) { $penScaled = 2500; $warnings[] = 'Source auth credentials missing.'; }

        $compositeScaled = $this->computeFixedPointComposite((int)round($authScore * 10000), $eqScaled, (int)round($fresh->freshnessScore * 10000), $verifScaled, $penScaled);
        $composite = $compositeScaled / 10000.0;
        $now = isset($context['reference_time']) && is_int($context['reference_time']) ? $context['reference_time'] : time();

        return new TrustEvaluationResult($source->sourceId, $authScore, $eqScaled / 10000.0, $fresh->freshnessScore, $verifScaled / 10000.0, $penScaled / 10000.0, $composite, $this->policy->resolveConfidenceTier($composite), $this->policy->policyVersion, gmdate('Y-m-d\TH:i:s\Z', $now), $explanations, $missing, $warnings);
    }

    public function computeFixedPointComposite(int $a, int $v, int $f, int $k, int $p): int
    {
        $wA = (int)round($this->policy->weightAuthority * 10000);
        $wV = (int)round($this->policy->weightEvidenceQuality * 10000);
        $wF = (int)round($this->policy->weightFreshness * 10000);
        $wK = (int)round($this->policy->weightVerificationStatus * 10000);
        $sum = (int)round(($wA * $a + $wV * $v + $wF * $f + $wK * $k) / 10000.0, 0, PHP_ROUND_HALF_UP) - $p;
        return max(0, min(10000, $sum));
    }

    /** @param array<int, string> $missing @param array<int, string> $warnings */
    private function verificationScaled(SourceDefinition $source, array &$missing, array &$warnings): int
    {
        $mechs = $source->accessMechanisms;
        if ($mechs === []) {
            $missing[] = 'access_mechanisms';
            $warnings[] = 'Source has zero access mechanisms defined.';
            return 0;
        }
        $sum = 0;
        foreach ($mechs as $m) {
            $st = (string)($m['verification_status'] ?? 'untested');
            $sum += (int)round((TrustPolicyConfiguration::VERIFICATION_STATUS_SCORES[$st] ?? 0.0) * 10000);
        }
        return (int)round($sum / count($mechs), 0, PHP_ROUND_HALF_UP);
    }
}
