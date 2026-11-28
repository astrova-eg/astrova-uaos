<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

use UniversalAgentOS\DTO\GovernanceReport;

/**
 * Exports machine-readable JSON and CSV governance compliance reports (Section 6 / REM-C-04).
 */
final class GovernanceReportWriter
{
    private const CSV_COLUMNS = [
        'file_path', 'tier', 'file_category', 'physical_lines',
        'approved_ceiling', 'exception_status', 'fragmentation_flag', 'remediation_owner',
    ];

    /** @return array{json: string, csv: string} */
    public function write(GovernanceReport $report, string $outputDir): array
    {
        $dir = rtrim($outputDir, '/\\');
        if (!is_dir($dir)) {
            mkdir($dir, 0755, true);
        }
        $jsonPath = $dir . DIRECTORY_SEPARATOR . 'governance-report.json';
        $csvPath = $dir . DIRECTORY_SEPARATOR . 'governance-report.csv';

        $payload = [
            'passed' => $report->passed,
            'files_scanned' => $report->filesScanned,
            'tier_counts' => $report->tierCounts,
            'violations' => $report->violations,
            'advisories' => $report->advisories,
            'coupling_violations' => $report->couplingViolations,
        ];
        file_put_contents($jsonPath, json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));

        $fh = fopen($csvPath, 'wb');
        if ($fh !== false) {
            fputcsv($fh, self::CSV_COLUMNS);
            $rows = array_merge($report->violations, $report->couplingViolations, $report->advisories);
            foreach ($rows as $row) {
                fputcsv($fh, [
                    (string)($row['file_path'] ?? $row['component'] ?? $row['directory'] ?? ''),
                    (string)($row['tier'] ?? ''),
                    (string)($row['file_category'] ?? $row['rule_id'] ?? ''),
                    (string)($row['physical_lines'] ?? 0),
                    (string)($row['approved_ceiling'] ?? 150),
                    (string)($row['exception_status'] ?? 'NONE'),
                    (string)($row['fragmentation_flag'] ?? ($row['rule_id'] === 'FRAGMENTATION_REVIEW_REQUIRED' ? 'FRAGMENTATION_REVIEW_REQUIRED' : 'OK')),
                    (string)($row['remediation_owner'] ?? 'DEV-AGENT'),
                ]);
            }
            fclose($fh);
        }

        return ['json' => $jsonPath, 'csv' => $csvPath];
    }
}
