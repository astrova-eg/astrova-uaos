<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Contracts\FreshnessEvaluatorInterface;
use UniversalAgentOS\Research\Contracts\TrustEvaluatorInterface;
use UniversalAgentOS\Research\Models\ExtractedClaim;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Models\TrustEvaluationResult;
use UniversalAgentOS\Research\Models\TrustPolicyConfiguration;

/**
 * Bit-reproducible trust evaluator using 1e-4 fixed-point scoring, PSL/IDNA dedup, and 0.00 unverified version clamping (REM-D-01).
 */
class TrustIntelligenceEngine implements TrustEvaluatorInterface
{
    private readonly TrustPolicyConfiguration $policy;
    private readonly FreshnessEvaluatorInterface $freshnessEngine;
    private readonly VersionIntelligenceEngine $versionEngine;
    private readonly DomainCorroborationNormalizer $corrobNormalizer;
    private readonly SourceTrustEvaluator $sourceEvaluator;

    public function __construct(
        ?TrustPolicyConfiguration $policy = null,
        ?FreshnessEvaluatorInterface $freshnessEngine = null,
        ?VersionIntelligenceEngine $versionEngine = null,
        ?DomainCorroborationNormalizer $corrobNormalizer = null
    ) {
        $this->policy = $policy ?? TrustPolicyConfiguration::createDefault();
        $this->freshnessEngine = $freshnessEngine ?? new FreshnessIntelligenceEngine($this->policy);
        $this->versionEngine = $versionEngine ?? new VersionIntelligenceEngine();
        $this->corrobNormalizer = $corrobNormalizer ?? new DomainCorroborationNormalizer();
        $this->sourceEvaluator = new SourceTrustEvaluator($this->policy, $this->freshnessEngine);
    }

    public function calculateAuthorityScore(SourceDefinition $source): float
    {
        return TrustPolicyConfiguration::AUTHORITY_TIER_SCORES[$source->authorityTier] ?? 0.05;
    }

    public function evaluateClaimConfidence(ExtractedClaim $claim, SourceDefinition $source, array $context = []): float
    {
        return (float)$this->assessTrust($claim, $source, $context)['confidence_score'];
    }

    public function classifyEvidentialState(ExtractedClaim $claim, SourceDefinition $source, array $context = []): string
    {
        $assessment = $this->assessTrust($claim, $source, $context);
        if (!empty($context['conflicts'])) {
            return 'UNRESOLVED_DISPUTE';
        }
        if ($assessment['version_match_code'] === 'STATUS_VERSION_MISMATCH') {
            return ExtractedClaim::STATUS_VERSION_MISMATCH;
        }
        $score = (float)$assessment['confidence_score'];
        if ($score >= $this->policy->thresholdHigh) { return ExtractedClaim::STATUS_VERIFIED_AUTHORITATIVE; }
        if ($score >= $this->policy->thresholdModerate) { return ExtractedClaim::STATUS_CORROBORATED_PRACTICE; }
        if ($score >= $this->policy->thresholdLow) { return 'CONDITIONALLY_VERIFIED'; }
        return ExtractedClaim::STATUS_UNVERIFIED_SPECULATION;
    }

    public function assessTrust(ExtractedClaim $claim, SourceDefinition $source, array $context = []): array
    {
        $authScore = $this->calculateAuthorityScore($source);
        $verRes = $this->versionEngine->scoreClaimVersionMatch($claim->applicableVersions, $context);
        $freshResult = $this->freshnessEngine->evaluateFreshness($source->lastVerifiedAt, $source, $context);

        $nInd = $this->corrobNormalizer->countIndependentSources((array)($context['corroborating_sources'] ?? []));
        $corrScaled = min(10000, 5000 * $nInd);
        $conflicts = (array)($context['conflicts'] ?? []);
        $penScaled = $conflicts !== [] ? 2500 : 0;

        $ineligibleSrc = in_array(strtoupper($source->status), ['REVOKED', 'SUSPENDED', 'DEPRECATED'], true)
            || ($claim->status === ExtractedClaim::STATUS_UNRESOLVED_DISPUTE && !empty($context['critical_dispute']))
            || $verRes['code'] === 'STATUS_VERSION_MISMATCH';

        $compositeScaled = $ineligibleSrc
            ? 0
            : $this->sourceEvaluator->computeFixedPointComposite(
                (int)round($authScore * 10000),
                (int)round($verRes['score'] * 10000),
                (int)round($freshResult->freshnessScore * 10000),
                $corrScaled,
                $penScaled
            );

        $score = $compositeScaled / 10000.0;
        return [
            'authority_score' => $authScore,
            'evidence_quality_score' => $verRes['score'],
            'version_match_code' => $verRes['code'],
            'freshness_score' => $freshResult->freshnessScore,
            'verification_status_score' => $corrScaled / 10000.0,
            'independent_corroboration_count' => $nInd,
            'conflict_penalty' => $penScaled / 10000.0,
            'confidence_score' => $score,
            'confidence_tier' => $this->policy->resolveConfidenceTier($score),
            'policy_version' => $this->policy->policyVersion,
            'policy_calibration_status' => TrustPolicyConfiguration::POLICY_CALIBRATION_STATUS,
        ];
    }

    public function evaluateSourceTrust(SourceDefinition $source, array $context = []): TrustEvaluationResult
    {
        return $this->sourceEvaluator->evaluate($source, $this->calculateAuthorityScore($source), $context);
    }
}
