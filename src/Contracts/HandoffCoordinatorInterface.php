<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\CapabilitySet;
use UniversalAgentOS\DTO\HandoffGrant;
use UniversalAgentOS\DTO\HandoffRequest;

/**
 * Delegation coordinator enforcing hop bounds, SoD, and monotonic capability intersection (REM-B-04).
 */
interface HandoffCoordinatorInterface
{
    /**
     * @throws \UniversalAgentOS\Exceptions\SodViolationException
     * @throws \UniversalAgentOS\Exceptions\AuthorizationDeniedException
     */
    public function initiateHandoff(
        HandoffRequest $request,
        CapabilitySet $parentCapabilities
    ): HandoffGrant;

    public function completeHandoff(string $handoffId, string $outcome): void;

    /**
     * @return array<int, HandoffGrant>
     */
    public function listLineage(string $rootRunId): array;
}
