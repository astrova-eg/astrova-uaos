<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Models\ConflictRecord;
use UniversalAgentOS\Research\Models\ResolutionDecision;

/**
 * Deterministic conflict resolution engine applying approved authority hierarchies,
 * version qualifications, context alignments, and fail-closed gate semantics.
 */
class ConflictResolver
{
    private ConflictResolutionStrategies $strategies;

    public function __construct(?ConflictResolutionStrategies $strategies = null)
    {
        $this->strategies = $strategies ?? new ConflictResolutionStrategies();
    }

    /**
     * @param array<string, mixed> $activeProfile
     * @param array<string, mixed> $context
     */
    public function resolveConflict(
        ConflictRecord $conflict,
        array $activeProfile = [],
        array $context = []
    ): ResolutionDecision {
        $citations = array_merge($conflict->claimA->citations, $conflict->claimB->citations);
        $eligibilityResolution = $this->strategies->resolveByEligibility($conflict, $citations);
        if ($eligibilityResolution !== null) {
            return $eligibilityResolution;
        }
        if ($conflict->contradictionType === ConflictRecord::TYPE_VERSION_DIVERGENCE) {
            return $this->strategies->resolveVersionDivergence($conflict, $activeProfile, $citations);
        }
        if ($conflict->contradictionType === ConflictRecord::TYPE_CONTEXT_DISCREPANCY) {
            return $this->strategies->resolveContextDiscrepancy($conflict, $activeProfile, $citations);
        }
        if ($conflict->contradictionType === ConflictRecord::TYPE_TEMPORAL_INVALIDATION) {
            return $this->strategies->resolveTemporalInvalidation($conflict, $citations);
        }
        return $this->strategies->resolveTechnicalContradiction($conflict, $citations);
    }
}
