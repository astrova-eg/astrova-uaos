<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

/**
 * Produces non-blocking advisory FRAGMENTATION_REVIEW_REQUIRED flags for architectural inspection.
 */
final class FragmentationReviewScanner
{
    public function __construct(
        private readonly PhysicalLineCounter $counter = new PhysicalLineCounter()
    ) {
    }

    /** @param array<int, string> $relativePhpFiles @return array{advisories: array<int, array<string, mixed>>, flagged_files: array<string, string>} */
    public function scan(string $projectRoot, array $relativePhpFiles): array
    {
        $root = rtrim($projectRoot, '/\\');
        $byDirTiny = [];
        $flaggedFiles = [];
        $advisories = [];

        foreach ($relativePhpFiles as $rel) {
            if (!str_ends_with(strtolower($rel), '.php') || $this->isExemptDtoOrContract($rel)) {
                continue;
            }
            $lines = $this->counter->countFile($root . '/' . $rel);
            if ($lines > 0 && $lines <= 25) {
                $dir = dirname($rel);
                $byDirTiny[$dir][] = ['file' => $rel, 'lines' => $lines];
            }
        }

        foreach ($byDirTiny as $dir => $tinyFiles) {
            if (count($tinyFiles) >= 6) {
                foreach ($tinyFiles as $row) {
                    $flaggedFiles[$row['file']] = 'FRAGMENTATION_REVIEW_REQUIRED';
                }
                $advisories[] = [
                    'rule_id' => 'FRAGMENTATION_REVIEW_REQUIRED',
                    'severity' => 'ADVISORY',
                    'directory' => $dir,
                    'tiny_file_count' => count($tinyFiles),
                    'remediation_owner' => 'ARCH-001',
                    'message' => "Directory '{$dir}' contains " . count($tinyFiles) . " small (<=25 line) classes; request ARCH-001 human review.",
                ];
            }
        }

        return ['advisories' => $advisories, 'flagged_files' => $flaggedFiles];
    }

    private function isExemptDtoOrContract(string $rel): bool
    {
        $norm = str_replace('\\', '/', $rel);
        return str_contains($norm, '/DTO/') || str_contains($norm, '/Contracts/') || str_contains($norm, '/Exceptions/');
    }
}
