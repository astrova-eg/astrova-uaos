<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

/**
 * Scans host Laravel files and manifests to guarantee zero production UAOS coupling (REM-C-04).
 */
final class ProductionCouplingScanner
{
    private const PROD_SCAN_DIRS = ['app', 'bootstrap', 'config', 'database', 'routes', 'resources'];
    private const BANNED_PATTERNS = [
        'PROD_COUPLING_NAMESPACE' => '/UniversalAgentOS\\\\/',
        'PROD_COUPLING_BRIDGE_CLASS' => '/\bRunnerBridgeClient\b/',
        'PROD_COUPLING_ORCHESTRATOR' => '/\bOrchestrator\b/',
        'PROD_COUPLING_DOT_AGENT_OS' => '/[\'"]\.agent-os(?:[\/\\\\]|$)/',
    ];

    /** @return array<int, array<string, mixed>> */
    public function scan(string $projectRoot): array
    {
        $root = rtrim($projectRoot, '/\\');
        $violations = [];

        $composerPath = $root . '/composer.json';
        if (is_file($composerPath)) {
            $composer = json_decode((string)file_get_contents($composerPath), true);
            $reqs = is_array($composer) ? (array)($composer['require'] ?? []) : [];
            foreach (array_keys($reqs) as $pkg) {
                if (str_starts_with(strtolower((string)$pkg), 'universal-agent-os/')) {
                    $violations[] = $this->violation('PROD_COUPLING_COMPOSER_REQUIRE', 'CRITICAL', 'composer.json', "Forbidden production dependency '{$pkg}' inside composer.json::require (dev-only permitted).");
                }
            }
        }

        $providersPath = $root . '/bootstrap/providers.php';
        if (is_file($providersPath) && str_contains((string)file_get_contents($providersPath), 'UniversalAgentOS')) {
            $violations[] = $this->violation('PROD_COUPLING_BOOTSTRAP_PROVIDER', 'BLOCKER', 'bootstrap/providers.php', 'Forbidden UniversalAgentOS provider registration inside bootstrap/providers.php.');
        }

        foreach (self::PROD_SCAN_DIRS as $dirName) {
            $dir = $root . DIRECTORY_SEPARATOR . $dirName;
            if (!is_dir($dir)) {
                continue;
            }
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $file) {
                if (!$file instanceof \SplFileInfo || !$file->isFile()) {
                    continue;
                }
                $rel = ltrim(str_replace('\\', '/', substr($file->getPathname(), strlen($root))), '/');
                if (str_starts_with($rel, 'bootstrap/cache/')) {
                    continue;
                }
                if (!str_ends_with(strtolower($rel), '.php')) {
                    continue;
                }
                $content = (string)file_get_contents($file->getPathname());
                foreach (self::BANNED_PATTERNS as $code => $regex) {
                    if (preg_match($regex, $content) === 1) {
                        $violations[] = $this->violation($code, 'CRITICAL', $rel, "Prohibited UAOS runtime reference matched '{$code}' inside production path '{$rel}'.");
                    }
                }
            }
        }

        return $violations;
    }

    /** @return array<string, mixed> */
    private function violation(string $ruleId, string $severity, string $file, string $message): array
    {
        return [
            'rule_id' => $ruleId, 'severity' => $severity, 'component' => $file,
            'file_path' => $file, 'passed' => false, 'message' => $message, 'remediation_owner' => 'DEV-HOST',
        ];
    }
}
