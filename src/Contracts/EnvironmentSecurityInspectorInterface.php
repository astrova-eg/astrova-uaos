<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\DoctorReport;

/**
 * Deterministic preflight inspector checking 64-bit PHP, ACLs, DB integrity, and dev-only isolation.
 */
interface EnvironmentSecurityInspectorInterface
{
    public function inspect(string $projectRoot, string $role = 'cli'): DoctorReport;

    /**
     * @throws \UniversalAgentOS\Exceptions\EnvironmentIncompatibleException
     */
    public function assertPreflightSafe(string $projectRoot, string $role = 'cli'): DoctorReport;
}
