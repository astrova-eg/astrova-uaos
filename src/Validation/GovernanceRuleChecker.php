<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

use UniversalAgentOS\Contracts\GovernanceRuleCheckerInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Security\VerificationKeyProviderInterface;
use UniversalAgentOS\DTO\GovernanceReport;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;

/**
 * Orchestrates 4-tier 150-line verification, Blade extraction, exceptions, and zero-prod coupling (REM-C-04).
 */
class GovernanceRuleChecker implements GovernanceRuleCheckerInterface
{
    private PathResolverInterface $pathResolver;
    private PhysicalLineCounter $lineCounter;
    private BladeExecutableExtractor $bladeExtractor;
    private GovernanceTierClassifier $tierClassifier;
    private SizeExceptionVerifier $exceptionVerifier;
    private ProductionCouplingScanner $couplingScanner;
    private FragmentationReviewScanner $fragScanner;
    private GovernanceReportWriter $reportWriter;

    public function __construct(
        private string $baseDir = '',
        ?PathResolverInterface $pathResolver = null,
        ?VerificationKeyProviderInterface $keyProvider = null
    ) {
        $this->pathResolver = $pathResolver ?? new PathResolver(projectRootDir: $baseDir !== '' ? $baseDir : null);
        $kp = $keyProvider ?? new PinnedEd25519KeyProvider($this->pathResolver);
        $this->lineCounter = new PhysicalLineCounter();
        $this->bladeExtractor = new BladeExecutableExtractor($this->lineCounter);
        $this->tierClassifier = new GovernanceTierClassifier($kp);
        $this->exceptionVerifier = new SizeExceptionVerifier($this->pathResolver, $kp);
        $this->couplingScanner = new ProductionCouplingScanner();
        $this->fragScanner = new FragmentationReviewScanner($this->lineCounter);
        $this->reportWriter = new GovernanceReportWriter();
    }

    public function checkAll(string $projectRoot): GovernanceReport
    {
        $root = rtrim($projectRoot, '/\\');
        $tierCounts = ['Tier A' => 0, 'Tier B' => 0, 'Tier C' => 0, 'Tier D' => 0];
        $violations = [];
        $scanned = 0;
        $relFiles = $this->collectProjectFiles($root);

        $frag = $this->fragScanner->scan($root, $relFiles);
        $baselineCheck = $this->tierClassifier->loadVerifiedBaseline($root);
        if ($baselineCheck['error'] !== null) {
            $violations[] = ['rule_id' => 'HOST_BASELINE_SIGNATURE_INVALID', 'severity' => 'BLOCKER', 'file_path' => '.agent-os/governance/host-baseline-manifest.json', 'tier' => 'Tier C', 'file_category' => 'manifest', 'physical_lines' => 0, 'approved_ceiling' => 150, 'exception_status' => 'INVALID', 'fragmentation_flag' => 'OK', 'remediation_owner' => 'HUMAN-SPONSOR', 'message' => $baselineCheck['error']];
        }

        foreach ($relFiles as $rel) {
            $row = $this->verifyLineCeiling($rel, $root);
            $scanned++;
            $tier = (string)($row['tier'] ?? 'Tier D');
            $tierCounts[$tier] = ($tierCounts[$tier] ?? 0) + 1;
            $row['fragmentation_flag'] = $frag['flagged_files'][$rel] ?? 'OK';
            if (!($row['passed'] ?? true)) {
                $violations[] = $row;
            }
        }

        $coupling = $this->checkProductionDecoupling($root);
        $passed = $violations === [] && $coupling === [];
        return new GovernanceReport($passed, $scanned, $violations, $frag['advisories'], $coupling, $tierCounts);
    }

    public function checkProductionDecoupling(string $projectRoot): array
    {
        return $this->couplingScanner->scan($projectRoot);
    }

    public function verifyLineCeiling(string $filePath, string $projectRoot): array
    {
        $root = rtrim($projectRoot, '/\\');
        $rel = ltrim(str_replace('\\', '/', $filePath), '/');
        $abs = $root . '/' . $rel;
        $meta = $this->tierClassifier->classify($rel, $abs, $root);

        if ($meta['exempt']) {
            return ['file_path' => $rel, 'tier' => $meta['tier'], 'file_category' => $meta['category'], 'physical_lines' => $this->lineCounter->countFile($abs), 'approved_ceiling' => 150, 'exception_status' => 'EXEMPT', 'passed' => true, 'remediation_owner' => 'NONE'];
        }

        $lines = str_ends_with(strtolower($rel), '.blade.php')
            ? $this->bladeExtractor->inspectBlade((string)@file_get_contents($abs))['executable_lines']
            : $this->lineCounter->countFile($abs);

        if ($lines <= 150) {
            return ['file_path' => $rel, 'tier' => $meta['tier'], 'file_category' => $meta['category'], 'physical_lines' => $lines, 'approved_ceiling' => 150, 'exception_status' => 'NONE', 'passed' => true, 'remediation_owner' => 'DEV-AGENT'];
        }

        $ex = $this->exceptionVerifier->evaluate($rel, $abs, $lines, $root);
        return [
            'rule_id' => $ex['valid'] ? 'RULE-2A-LINE-CEILING' : $ex['status'],
            'severity' => 'CRITICAL', 'file_path' => $rel, 'tier' => $meta['tier'], 'file_category' => $meta['category'],
            'physical_lines' => $lines, 'approved_ceiling' => $ex['approved_ceiling'], 'exception_status' => $ex['status'],
            'passed' => $ex['valid'], 'remediation_owner' => 'DEV-AGENT', 'message' => $ex['reason'],
        ];
    }

    public function exportReports(GovernanceReport $report, string $outputDir): array
    {
        return $this->reportWriter->write($report, $outputDir);
    }

    /** @param list<array<string, mixed>> $findings */
    public function checkLineCountCeiling(array &$findings): void
    {
        $root = $this->baseDir !== '' && is_dir($this->baseDir . '/src') ? $this->baseDir : $this->pathResolver->getProjectRootDir();
        $report = $this->checkAll($root);
        foreach ($report->violations as $v) {
            $findings[] = ['rule_id' => $v['rule_id'] ?? 'RULE-2A-LINE-CEILING', 'severity' => 'CRITICAL', 'component' => $v['file_path'], 'actual' => $v['message'] ?? '', 'passed' => false];
        }
    }

    /** @param list<array<string, mixed>> $findings */
    public function checkRegistryIntegrity(array &$findings): void
    {
        $path = ($this->baseDir !== '' ? $this->baseDir : $this->pathResolver->getPackageResourcesDir()) . '/registry/skill-registry.json';
        $data = is_file($path) ? json_decode((string)file_get_contents($path), true) : null;
        $ok = is_array($data) && (($data['deprecated'] ?? true) === false);
        $findings[] = ['rule_id' => 'SKILL-REGISTRY-CANONICAL', 'severity' => 'BLOCKER', 'component' => 'registry/skill-registry.json', 'passed' => $ok];
    }

    /** @return array<int, string> */
    private function collectProjectFiles(string $root): array
    {
        $files = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            if ($f instanceof \SplFileInfo && $f->isFile()) {
                $rel = ltrim(str_replace('\\', '/', substr($f->getPathname(), strlen($root))), '/');
                if (!str_starts_with($rel, 'vendor/') && !str_starts_with($rel, '.git/') && !str_starts_with($rel, 'node_modules/')) {
                    $files[] = $rel;
                }
            }
        }
        sort($files, SORT_STRING);
        return $files;
    }
}
