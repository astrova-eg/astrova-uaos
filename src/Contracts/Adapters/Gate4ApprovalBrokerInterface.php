<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Adapters;

use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Response;

/**
 * Mediates out-of-band Gate 4 challenge emission and Ed25519 approval verification (REM-H-02).
 */
interface Gate4ApprovalBrokerInterface
{
    /**
     * Submits a canonical authorization challenge and verifies signed response if present.
     */
    public function submitAndVerify(Gate4Request $request): Gate4Response;
}
