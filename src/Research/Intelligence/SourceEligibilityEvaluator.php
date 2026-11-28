<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Contracts\FreshnessEvaluatorInterface;
use UniversalAgentOS\Research\Contracts\SourceEligibilityEvaluatorInterface;
use UniversalAgentOS\Research\Contracts\SourceValidatorInterface;
use UniversalAgentOS\Research\Models\FreshnessEvaluationResult;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Models\SourceEligibilityDecision;
use UniversalAgentOS\Research\Models\SourceLifecycleState;
use UniversalAgentOS\Research\Models\TrustPolicyConfiguration;
use UniversalAgentOS\Research\Validation\SourceDefinitionValidator;

/**
 * Enforces upstream source eligibility, lifecycle exclusions, freshness bounds, and secret hygiene (REM-D-01).
 */
class SourceEligibilityEvaluator implements SourceEligibilityEvaluatorInterface
{
    private readonly TrustPolicyConfiguration $policy;
    private readonly SourceValidatorInterface $validator;
    private readonly TrustIntelligenceEngine $trustEngine;
    private readonly FreshnessEvaluatorInterface $freshnessEngine;

    public function __construct(
        ?TrustPolicyConfiguration $policy = null,
        ?SourceValidatorInterface $validator = null,
        ?TrustIntelligenceEngine $trustEngine = null,
        ?FreshnessEvaluatorInterface $freshnessEngine = null
    ) {
        $this->policy = $policy ?? TrustPolicyConfiguration::createDefault();
        $this->validator = $validator ?? new SourceDefinitionValidator();
        $this->trustEngine = $trustEngine ?? new TrustIntelligenceEngine($this->policy);
        $this->freshnessEngine = $freshnessEngine ?? new FreshnessIntelligenceEngine($this->policy);
    }

    public function evaluateEligibility(SourceDefinition $source, array $context = []): SourceEligibilityDecision
    {
        $now = isset($context['reference_time']) && is_int($context['reference_time']) ? $context['reference_time'] : time();
        $evalAt = gmdate('Y-m-d\TH:i:s\Z', $now);
        $state = $context['lifecycle_state'] ?? $source->status;

        if ($state === SourceLifecycleState::STATE_REVOKED) {
            return $this->deny($source->sourceId, SourceEligibilityDecision::STATUS_REVOKED, $evalAt, ['Source formally revoked.'], ["Source '{$source->sourceId}' is in REVOKED lifecycle state."]);
        }
        if ($state === SourceLifecycleState::STATE_SUSPENDED) {
            return $this->deny($source->sourceId, SourceEligibilityDecision::STATUS_SUSPENDED, $evalAt, ['Source temporarily suspended.'], ["Source '{$source->sourceId}' is currently SUSPENDED."]);
        }
        if ($state === SourceLifecycleState::STATE_DEPRECATED || $source->status === SourceDefinition::STATUS_DEPRECATED) {
            return new SourceEligibilityDecision($source->sourceId, SourceEligibilityDecision::STATUS_DEPRECATED, false, 0.20, 'INSUFFICIENT', 0.10, FreshnessEvaluationResult::STATE_STALE, $this->policy->policyVersion, $evalAt, ['Source is deprecated.'], ['Source marked deprecated.']);
        }
        if (($valErrors = $this->validator->validate($source)) !== []) {
            return $this->deny($source->sourceId, SourceEligibilityDecision::STATUS_INELIGIBLE, $evalAt, ['Schema validation failed.'], array_map(static fn (string $e): string => "Validation defect: {$e}", $valErrors), FreshnessEvaluationResult::STATE_INVALID);
        }

        $domain = (string)($source->domains[0] ?? 'A');
        $freshCtx = array_merge(['domain' => $domain], $context);
        $fresh = $this->freshnessEngine->evaluateFreshness($source->lastVerifiedAt, $source, $freshCtx);
        $trust = $this->trustEngine->evaluateSourceTrust($source, $freshCtx);
        $violations = [];
        if ($fresh->isExpired()) { $violations[] = "Source evidence has expired (age: {$fresh->ageHours}h exceeds limit)."; }
        if (($source->authProfile['requires_auth'] ?? false) === true) {
            $envKey = (string)($source->authProfile['env_var_key'] ?? '');
            if (ctype_xdigit($envKey) && strlen($envKey) >= 24) { $violations[] = 'Hard policy violation: raw credential detected in auth_profile.'; }
        }
        if (in_array($domain, ['B', 'C'], true) && ($fresh->isExpired() || $fresh->isStale())) {
            $violations[] = "Critical security domain '{$domain}' forbids stale or expired evidence.";
        }
        if ($violations !== []) {
            return new SourceEligibilityDecision($source->sourceId, SourceEligibilityDecision::STATUS_INELIGIBLE, false, $trust->compositeScore, $trust->confidenceTier, $fresh->freshnessScore, $fresh->state, $this->policy->policyVersion, $evalAt, ['Hard policy or freshness violations prevent source eligibility.'], $violations);
        }
        if ($trust->confidenceTier === 'HIGH' || $trust->confidenceTier === 'MODERATE') {
            return new SourceEligibilityDecision($source->sourceId, SourceEligibilityDecision::STATUS_ELIGIBLE, true, $trust->compositeScore, $trust->confidenceTier, $fresh->freshnessScore, $fresh->state, $this->policy->policyVersion, $evalAt, ["Trust score {$trust->compositeScore} ({$trust->confidenceTier}) meets eligibility threshold."]);
        }
        if ($trust->confidenceTier === 'LOW') {
            $conds = ['Mandatory secondary corroboration required before accepting claims.'];
            if ($fresh->isAging()) { $conds[] = 'Evidence is aging; upstream revalidation recommended.'; }
            return new SourceEligibilityDecision($source->sourceId, SourceEligibilityDecision::STATUS_CONDITIONALLY_ELIGIBLE, true, $trust->compositeScore, $trust->confidenceTier, $fresh->freshnessScore, $fresh->state, $this->policy->policyVersion, $evalAt, ["Trust score {$trust->compositeScore} (LOW) qualifies for conditional eligibility only."], [], $conds);
        }
        return new SourceEligibilityDecision($source->sourceId, SourceEligibilityDecision::STATUS_INELIGIBLE, false, $trust->compositeScore, $trust->confidenceTier, $fresh->freshnessScore, $fresh->state, $this->policy->policyVersion, $evalAt, ["Trust score {$trust->compositeScore} is INSUFFICIENT (< {$this->policy->thresholdLow})."]);
    }

    /** @param array<int, string> $reasons @param array<int, string> $violations */
    private function deny(string $id, string $status, string $at, array $reasons, array $violations, string $fState = FreshnessEvaluationResult::STATE_UNVERIFIED): SourceEligibilityDecision
    {
        return new SourceEligibilityDecision($id, $status, false, 0.0, 'INSUFFICIENT', 0.0, $fState, $this->policy->policyVersion, $at, $reasons, $violations);
    }
}
