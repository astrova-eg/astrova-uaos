<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Models\ConflictRecord;
use UniversalAgentOS\Research\Models\ExtractedClaim;
use UniversalAgentOS\Research\Models\ResolutionDecision;

/**
 * Resolution strategy handlers for eligibility, version divergence, deployment context, temporal invalidation, and authority hierarchy.
 */
final class ConflictResolutionStrategies
{
    /**
     * @param array<int, array<string, mixed>> $citations
     */
    public function resolveByEligibility(ConflictRecord $conflict, array $citations): ?ResolutionDecision
    {
        $statusA = $conflict->sourceA?->status ?? 'active';
        $statusB = $conflict->sourceB?->status ?? 'active';
        $ineligibleA = in_array($statusA, ['revoked', 'suspended', 'deprecated'], true);
        $ineligibleB = in_array($statusB, ['revoked', 'suspended', 'deprecated'], true);

        if ($ineligibleA && !$ineligibleB) {
            return $this->decision($conflict, ResolutionDecision::STATUS_RESOLVED, "Claim B prevailing: Source A ('{$conflict->sourceA?->sourceId}') is ineligible ({$statusA}).", false, $conflict->claimB, $conflict->claimA, $citations);
        }
        if ($ineligibleB && !$ineligibleA) {
            return $this->decision($conflict, ResolutionDecision::STATUS_RESOLVED, "Claim A prevailing: Source B ('{$conflict->sourceB?->sourceId}') is ineligible ({$statusB}).", false, $conflict->claimA, $conflict->claimB, $citations);
        }
        return null;
    }

    /**
     * @param array<string, mixed> $activeProfile
     * @param array<int, array<string, mixed>> $citations
     */
    public function resolveVersionDivergence(ConflictRecord $conflict, array $activeProfile, array $citations): ResolutionDecision
    {
        $targetVersion = (string)($activeProfile['php_version'] ?? $activeProfile['framework_version'] ?? '');
        if ($targetVersion !== '') {
            $matchA = in_array($targetVersion, $conflict->claimA->applicableVersions, true);
            $matchB = in_array($targetVersion, $conflict->claimB->applicableVersions, true);
            if ($matchA && !$matchB) {
                return $this->decision($conflict, ResolutionDecision::STATUS_RESOLVED, "Resolved by version qualification: Claim A applies to active project target {$targetVersion}.", false, $conflict->claimA, $conflict->claimB, $citations);
            }
            if ($matchB && !$matchA) {
                return $this->decision($conflict, ResolutionDecision::STATUS_RESOLVED, "Resolved by version qualification: Claim B applies to active project target {$targetVersion}.", false, $conflict->claimB, $conflict->claimA, $citations);
            }
        }
        return $this->decision($conflict, ResolutionDecision::STATUS_RESOLVED_WITH_LIMITATIONS, 'Version divergence: Both claims valid under differing versions. Qualified in dossier with both versions recorded.', false, null, null, $citations);
    }

    /**
     * @param array<string, mixed> $activeProfile
     * @param array<int, array<string, mixed>> $citations
     */
    public function resolveContextDiscrepancy(ConflictRecord $conflict, array $activeProfile, array $citations): ResolutionDecision
    {
        $hostOs = strtolower((string)($activeProfile['os'] ?? PHP_OS_FAMILY));
        return $this->decision($conflict, ResolutionDecision::STATUS_RESOLVED_WITH_LIMITATIONS, "Resolved by deployment context: Qualified for active environment ({$hostOs}). Contradiction preserved as alternative operational mode.", false, null, null, $citations);
    }

    /**
     * @param array<int, array<string, mixed>> $citations
     */
    public function resolveTemporalInvalidation(ConflictRecord $conflict, array $citations): ResolutionDecision
    {
        if ($conflict->claimA->confidenceScore > $conflict->claimB->confidenceScore) {
            return $this->decision($conflict, ResolutionDecision::STATUS_RESOLVED, "Resolved by temporal superiority: Claim A has higher confidence ({$conflict->claimA->confidenceScore}) and newer currency.", false, $conflict->claimA, $conflict->claimB, $citations);
        }
        return $this->decision($conflict, ResolutionDecision::STATUS_RESOLVED, "Resolved by temporal superiority: Claim B has higher confidence ({$conflict->claimB->confidenceScore}) and newer currency.", false, $conflict->claimB, $conflict->claimA, $citations);
    }

    /**
     * @param array<int, array<string, mixed>> $citations
     */
    public function resolveTechnicalContradiction(ConflictRecord $conflict, array $citations): ResolutionDecision
    {
        $tierA = $conflict->sourceA?->authorityTier ?? 5;
        $tierB = $conflict->sourceB?->authorityTier ?? 5;

        if ($tierA <= 2 && $tierB > 2) {
            return $this->decision($conflict, ResolutionDecision::STATUS_RESOLVED, "Resolved by Authority Hierarchy: Claim A is backed by Tier {$tierA} authoritative source, overriding Tier {$tierB}.", false, $conflict->claimA, $conflict->claimB, $citations);
        }
        if ($tierB <= 2 && $tierA > 2) {
            return $this->decision($conflict, ResolutionDecision::STATUS_RESOLVED, "Resolved by Authority Hierarchy: Claim B is backed by Tier {$tierB} authoritative source, overriding Tier {$tierA}.", false, $conflict->claimB, $conflict->claimA, $citations);
        }
        if ($conflict->isCritical) {
            return new ResolutionDecision(
                conflictId: $conflict->conflictId,
                status: ResolutionDecision::STATUS_UNRESOLVED_CRITICAL,
                rationale: 'Unresolved critical contradiction: Direct technical dispute between equivalent authority sources affecting security or architecture. Gate 0 strictly BLOCKED.',
                blocksGate0: true,
                prevailingClaim: null,
                supersededClaim: null,
                requiresFollowUpEvidence: true,
                followUpRequirement: "Mandatory architectural escalation to Department C and Department M. Requires independent RFC or upstream maintainer verification for '{$conflict->targetSubject}'.",
                citationsPreserved: $citations
            );
        }
        return $this->decision($conflict, ResolutionDecision::STATUS_UNRESOLVED_NONCRITICAL, 'Noncritical unresolved dispute: Disagreement on implementation style or secondary configuration. Documented in dossier with accepted limitations.', false, null, null, $citations);
    }

    /**
     * @param array<int, array<string, mixed>> $citations
     */
    private function decision(
        ConflictRecord $conflict,
        string $status,
        string $rationale,
        bool $blocksGate0,
        ?ExtractedClaim $prevailing,
        ?ExtractedClaim $superseded,
        array $citations
    ): ResolutionDecision {
        return new ResolutionDecision(
            conflictId: $conflict->conflictId,
            status: $status,
            rationale: $rationale,
            blocksGate0: $blocksGate0,
            prevailingClaim: $prevailing,
            supersededClaim: $superseded,
            requiresFollowUpEvidence: false,
            citationsPreserved: $citations
        );
    }
}
