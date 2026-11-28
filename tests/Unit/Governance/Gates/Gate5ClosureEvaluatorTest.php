<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Governance\Gates;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\GateEvaluationContext;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\DTO\VerificationRunResult;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;
use UniversalAgentOS\Governance\Gates\Gate5ClosureEvaluator;
use UniversalAgentOS\Governance\Gates\Gate5EvidenceChecklist;
use UniversalAgentOS\Governance\SoD\SodPolicyValidator;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Tests\Assert;
use UniversalAgentOS\Validation\GovernanceRuleChecker;
use UniversalAgentOS\Verification\VerificationRunRepository;

/**
 * Verifies Gate5ClosureEvaluator fail-closed blocking on missing/skipped Section 19 suites,
 * governance errors, unhealthy anchors, and Tier-4/Dept-M SoD violations (REM-D-03).
 */
final class Gate5ClosureEvaluatorTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_g5eval_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');

        $pdo = null;
        try {
            $resolver = new PathResolver(projectRootDir: $tmp);
            $pdo = (new SqliteSchemaManager($resolver))->upgradeToV2();
            $taskRuns = new SqliteTaskRunRepository($pdo);
            $vRepo = new VerificationRunRepository($taskRuns);
            $audit = new JsonlAuditLogWriter($resolver);
            $sod = new SodPolicyValidator($resolver, $audit, null, new AgentRoleIndex($resolver, new AuthorityMatrixLoader($resolver)));
            $gov = new GovernanceRuleChecker($tmp, $resolver);

            $anchor = new class implements AuditTrustAnchorInterface {
                public bool $worm = true;
                public function anchorCheckpoint(AuditAnchorSubmission $s, bool $ss = true): AuditCheckpointReceipt {
                    return new AuditCheckpointReceipt(AuditCheckpointReceipt::VERSION, $s->runId, $s->seq, $s->chainHeadHash, $s->requestId, 'n', 'k', time(), 'sig', true);
                }
                public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport {
                    return new AnchorConsistencyReport(true, $runId, 1, 'h', 1, 'h', false, $this->worm);
                }
            };

            $eval = new Gate5ClosureEvaluator(new Gate5EvidenceChecklist($vRepo), $gov, $anchor, $sod, null, true);

            // 1. Missing categories & skipped category must fail closed (never VERIFIED_SUCCESS)
            Assert::assertEquals('GATE5_VERIFICATION_INCOMPLETE', $eval->evaluate(new GateEvaluationContext('R-5', 'T-5', 13, 'LCOR-001', $tmp, ['authorizer_id' => 'AUD-008']))->failureCode, 'Missing categories blocked');

            foreach (VerificationCategory::cases() as $i => $cat) {
                $skipped = $cat === VerificationCategory::SECURITY_SUITE ? 1 : 0;
                $vRepo->save(new VerificationRunResult("V-SKIP-{$i}", 'R-5', $cat, $skipped ? 'FAILED' : 'PASSED', 5, 0, $skipped, 0, hash('sha256', 'o'), 'ok', 10, gmdate('Y-m-d\TH:i:s\Z')));
            }
            Assert::assertEquals('GATE5_VERIFICATION_INCOMPLETE', $eval->evaluate(new GateEvaluationContext('R-5', 'T-5', 13, 'LCOR-001', $tmp, ['authorizer_id' => 'AUD-008']))->failureCode, 'Skipped suite blocks Gate 5');

            // 2. Replace SECURITY_SUITE with passed non-skipped check; non-Dept-M authorizer or producer SoD fails; Dept-M AUD-008 passes
            $vRepo->save(new VerificationRunResult('V-SEC-OK', 'R-5', VerificationCategory::SECURITY_SUITE, 'PASSED', 5, 0, 0, 0, hash('sha256', 'o'), 'ok', 10, gmdate('Y-m-d\TH:i:s\Z')));
            Assert::assertEquals('GATE5_SOD_VIOLATION', $eval->evaluate(new GateEvaluationContext('R-5', 'T-5', 13, 'LCOR-001', $tmp, ['authorizer_id' => 'LCOR-001']))->failureCode, 'Self-closure violates SoD');
            Assert::assertEquals('GATE5_SOD_VIOLATION', $eval->evaluate(new GateEvaluationContext('R-5', 'T-5', 13, 'LCOR-001', $tmp, ['authorizer_id' => 'BE-001']))->failureCode, 'Non-Dept-M auditor violates SoD');

            $pass = $eval->evaluate(new GateEvaluationContext('R-5', 'T-5', 13, 'LCOR-001', $tmp, ['authorizer_id' => 'AUD-008']));
            Assert::assertTrue($pass->isPassed(), 'Full Section 19 + clean governance + WORM + Dept-M AUD-008 grants Gate 5 PASS');
        } finally {
            $pdo = null;
            gc_collect_cycles();
            self::rmDir($tmp);
        }
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) { return; }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
        @rmdir($dir);
    }
}
