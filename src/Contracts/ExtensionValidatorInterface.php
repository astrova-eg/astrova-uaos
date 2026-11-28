<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

/**
 * Validates Layer 3 host extensions against Constitutional Invariants (REM-C-04).
 */
interface ExtensionValidatorInterface
{
    /**
     * Scans custom extensions under .agent-os/ and enforces constitutional integrity.
     *
     * @return array<string, int>
     * @throws \UniversalAgentOS\Exceptions\GovernanceViolationException
     */
    public function validateExtensions(): array;
}
