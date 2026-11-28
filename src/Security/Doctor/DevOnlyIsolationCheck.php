<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Doctor;

use UniversalAgentOS\Validation\ProductionCouplingScanner;

/**
 * Verifies dev-only Composer placement, zero bootstrap/app coupling, and deployment exclusions (REM-E-03).
 */
final class DevOnlyIsolationCheck
{
    public function __construct(private readonly ProductionCouplingScanner $scanner = new ProductionCouplingScanner())
    {
    }

    /** @return array<int, array<string, mixed>> */
    public function evaluate(string $projectRoot): array
    {
        $root = rtrim($projectRoot, '/\\');
        $violations = $this->scanner->scan($root);
        $blockingIds = array_column($violations, 'rule_id');

        $composerOk = !in_array('PROD_COUPLING_COMPOSER_REQUIRE', $blockingIds, true);
        $checks = [[
            'id' => 'composer_dev_only', 'category' => 'dev_isolation', 'status' => $composerOk ? 'PASS' : 'FAIL',
            'blocking' => !$composerOk, 'code' => $composerOk ? 'OK' : 'RUNNER_OR_ENV_UNSAFE',
            'message' => $composerOk ? 'No universal-agent-os/* dependency present in composer.json::require.' : 'Prohibited universal-agent-os/* found inside composer.json::require.',
            'details' => [],
        ]];

        $prodViolations = array_values(array_filter($violations, static fn (array $v): bool => ($v['rule_id'] ?? '') !== 'PROD_COUPLING_COMPOSER_REQUIRE'));
        $couplingOk = $prodViolations === [];
        $checks[] = [
            'id' => 'production_coupling_scan', 'category' => 'dev_isolation', 'status' => $couplingOk ? 'PASS' : 'FAIL',
            'blocking' => !$couplingOk, 'code' => $couplingOk ? 'OK' : 'RUNNER_OR_ENV_UNSAFE',
            'message' => $couplingOk ? 'Zero UAOS references in bootstrap/providers.php or production app directories.' : (string)($prodViolations[0]['message'] ?? 'Production UAOS coupling detected.'),
            'details' => ['violation_count' => count($prodViolations)],
        ];

        $checks[] = $this->checkDeployExclusions($root);
        return $checks;
    }

    /** @return array<string, mixed> */
    private function checkDeployExclusions(string $root): array
    {
        $composer = is_file($root . '/composer.json') ? json_decode((string)file_get_contents($root . '/composer.json'), true) : [];
        if (is_array($composer) && ($composer['name'] ?? '') === 'universal-agent-os/agent-os') {
            return ['id' => 'deploy_exclusions', 'category' => 'dev_isolation', 'status' => 'PASS', 'blocking' => false, 'code' => 'OK', 'message' => 'UAOS package self-repository checked.', 'details' => []];
        }
        $combined = '';
        foreach (['.gitignore', '.deployignore', '.gitattributes'] as $f) {
            if (is_file($root . '/' . $f)) { $combined .= "\n" . (string)file_get_contents($root . '/' . $f); }
        }
        if (trim($combined) === '') {
            return ['id' => 'deploy_exclusions', 'category' => 'dev_isolation', 'status' => 'WARN', 'blocking' => false, 'code' => 'EXCLUSION_UNCONFIGURED', 'message' => 'No .gitignore/.deployignore exclusion manifest found for .agent-os/, AGENTS.md, CLAUDE.md.', 'details' => []];
        }
        $missing = array_values(array_filter(['.agent-os', 'AGENTS.md', 'CLAUDE.md'], static fn (string $pat): bool => !str_contains($combined, $pat)));
        $ok = $missing === [];
        return [
            'id' => 'deploy_exclusions', 'category' => 'dev_isolation', 'status' => $ok ? 'PASS' : 'WARN',
            'blocking' => false, 'code' => $ok ? 'OK' : 'EXCLUSION_INCOMPLETE',
            'message' => $ok ? 'Deployment/SCM exclusions cover .agent-os/, AGENTS.md, and CLAUDE.md.' : 'Exclusion config missing entries: ' . implode(', ', $missing),
            'details' => ['missing' => $missing],
        ];
    }
}
