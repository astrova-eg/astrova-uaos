<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\GovernanceReport;

/**
 * Deterministic 4-tier 150-line file-size, Blade AST, exception signature, and decoupling checker (REM-C-04).
 */
interface GovernanceRuleCheckerInterface
{
    public function checkAll(string $projectRoot): GovernanceReport;

    /**
     * Scans host application paths and manifests for prohibited runtime UAOS coupling.
     *
     * @return array<int, array<string, mixed>>
     */
    public function checkProductionDecoupling(string $projectRoot): array;

    /**
     * Measures effective physical lines for a single target file under Section 6.1.
     *
     * @return array<string, mixed>
     */
    public function verifyLineCeiling(string $filePath, string $projectRoot): array;

    /**
     * Writes JSON and CSV governance audit reports into the requested directory.
     *
     * @return array{json: string, csv: string}
     */
    public function exportReports(GovernanceReport $report, string $outputDir): array;
}
