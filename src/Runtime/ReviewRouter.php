<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use UniversalAgentOS\Contracts\HandoffCoordinatorInterface;
use UniversalAgentOS\Contracts\SodPolicyInterface;
use UniversalAgentOS\DTO\CapabilitySet;
use UniversalAgentOS\DTO\HandoffGrant;
use UniversalAgentOS\DTO\HandoffRequest;
use UniversalAgentOS\Exceptions\SodViolationException;

/**
 * Routes engineering deliverables to independent reviewers/auditors via SoD & HandoffCoordinator (REM-B-04).
 */
class ReviewRouter
{
    public function __construct(
        private readonly ?SodPolicyInterface $sodPolicy = null,
        private readonly ?HandoffCoordinatorInterface $handoffCoordinator = null
    ) {
    }

    public function routeReview(string $authorAgentId, int $stage): string
    {
        $auditor = match (true) {
            $stage === 4 => 'RVAL-001',
            $stage === 6 => 'STD-001',
            $stage === 8 => 'ARCH-001',
            $stage >= 10 && $stage <= 12 => 'AUD-008',
            $stage === 13 => 'ACPT-001',
            default => 'AUD-001',
        };
        if ($this->violatesSeparationOfDuties($authorAgentId, $auditor)) {
            $auditor = str_starts_with(strtoupper($authorAgentId), 'AUD') ? 'QGOV-001' : 'AUD-008';
        }
        return $auditor;
    }

    public function routeReviewWithHandoff(
        string $rootRunId,
        string $parentRunId,
        string $taskId,
        string $authorAgentId,
        int $stage,
        CapabilitySet $parentCapabilities,
        int $hopDepth = 0
    ): HandoffGrant {
        $reviewer = $this->routeReview($authorAgentId, $stage);
        $reviewAction = $stage >= 10 ? 'audit_deliverables' : 'review_artifact';
        if ($this->handoffCoordinator === null) {
            throw new SodViolationException('HandoffCoordinator required for auditable review delegation.');
        }
        $req = new HandoffRequest(
            rootRunId: $rootRunId,
            parentRunId: $parentRunId,
            taskId: $taskId,
            sourceAgentId: $authorAgentId,
            targetAgentId: $reviewer,
            targetRoleAction: $reviewAction,
            requestedCapabilities: new CapabilitySet($parentCapabilities->maxAuthorityTier, array_values(array_intersect([$reviewAction, 'read_artifact'], $parentCapabilities->actions))),
            hopDepth: $hopDepth,
            reason: "Stage {$stage} independent review"
        );
        return $this->handoffCoordinator->initiateHandoff($req, $parentCapabilities);
    }

    public function violatesSeparationOfDuties(string $creatorAgentId, string $auditorAgentId): bool
    {
        if (strcasecmp($creatorAgentId, $auditorAgentId) === 0) {
            return true;
        }
        if (str_starts_with(strtoupper($creatorAgentId), 'AUD') && str_starts_with(strtoupper($auditorAgentId), 'AUD')) {
            return true;
        }
        if ($this->sodPolicy !== null) {
            try {
                $this->sodPolicy->assertAllowed('REVIEW-CHECK', 'REVIEW-CHECK', $auditorAgentId, 'audit_deliverables', ['author' => [$creatorAgentId]]);
            } catch (SodViolationException) {
                return true;
            }
        }
        return false;
    }
}
