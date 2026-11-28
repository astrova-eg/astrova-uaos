<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

/**
 * Verifies task specifications, agent registry integrity, skill resolution, and SoD baselines (REM-D-01).
 */
interface SpecificationCheckerInterface
{
    /**
     * Runs all specification and registry checks, returning findings and pass status.
     *
     * @return array{passed: bool, findings: list<array<string, mixed>>}
     */
    public function checkAll(): array;

    /**
     * Validates an explicit task specification payload against objective, constraints, and criteria rules.
     *
     * @param array<string, mixed> $specification
     * @return array{passed: bool, findings: list<array<string, mixed>>}
     */
    public function verifySpecification(array $specification): array;
}
