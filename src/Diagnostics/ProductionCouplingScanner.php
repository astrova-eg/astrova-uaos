<?php

declare(strict_types=1);

namespace UniversalAgentOS\Diagnostics;

use UniversalAgentOS\Validation\ProductionCouplingScanner as CoreCouplingScanner;

/**
 * Diagnostics facade combining core AST/manifest coupling checks with --no-dev cache inspection (REM-G-01 / REM-G-02).
 */
final class ProductionCouplingScanner
{
    public function __construct(private readonly CoreCouplingScanner $scanner = new CoreCouplingScanner())
    {
    }

    /** @return array{passed: bool, violation_count: int, violations: array<int, array<string, mixed>>, checked_paths: array<int, string>} */
    public function scanLaravelHost(string $rootPath, bool $checkBuildCache = true): array
    {
        $root = rtrim($rootPath, '/\\');
        $violations = $this->scanner->scan($root);
        $checked = ['composer.json', 'bootstrap/providers.php', 'app/', 'bootstrap/', 'config/', 'database/', 'routes/', 'resources/'];

        if ($checkBuildCache) {
            $cachePkg = $root . '/bootstrap/cache/packages.php';
            $checked[] = 'bootstrap/cache/packages.php';
            if (is_file($cachePkg) && str_contains((string)file_get_contents($cachePkg), 'UniversalAgentOS')) {
                $violations[] = [
                    'rule_id' => 'PROD_COUPLING_PACKAGE_CACHE',
                    'severity' => 'BLOCKER',
                    'component' => 'bootstrap/cache/packages.php',
                    'file_path' => 'bootstrap/cache/packages.php',
                    'passed' => false,
                    'message' => 'UniversalAgentOS entry found inside bootstrap/cache/packages.php.',
                    'remediation_owner' => 'DEV-HOST',
                ];
            }
        }

        return [
            'passed' => $violations === [],
            'violation_count' => count($violations),
            'violations' => $violations,
            'checked_paths' => $checked,
        ];
    }
}
