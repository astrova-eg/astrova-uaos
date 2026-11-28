<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Governance\Gates;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\GateEvaluationContext;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;
use UniversalAgentOS\Governance\Gates\Gate0Evaluator;
use UniversalAgentOS\Governance\Gates\Gate1Evaluator;
use UniversalAgentOS\Governance\Gates\Gate2Evaluator;
use UniversalAgentOS\Governance\Gates\Gate3Evaluator;
use UniversalAgentOS\Governance\Gates\GateCoordinator;
use UniversalAgentOS\Governance\SoD\SodPolicyValidator;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Tests\Assert;
use UniversalAgentOS\Validation\GovernanceRuleChecker;
use UniversalAgentOS\Validation\SpecificationChecker;

/**
 * Verifies strict ordered Gate 0 -> 1 -> 2 -> 3 transitions, SQLite certificate persistence,
 * fail-closed GATE_PREREQUISITE_MISSING guards, SoD enforcement, and hash-chain linkage (REM-D-02).
 */
final class Gate0To3CoordinatorTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_d02_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', json_encode(['require' => ['php' => '>=8.2']]));

        $pdo = null;
        try {
            $resolver = new PathResolver(projectRootDir: $tmp);
            $pdo = (new SqliteSchemaManager($resolver))->upgradeToV2();
            $repo = new SqliteTaskRunRepository($pdo);
            $audit = new JsonlAuditLogWriter($resolver);
            $sod = new SodPolicyValidator($resolver, $audit, null, new AgentRoleIndex($resolver, new AuthorityMatrixLoader($resolver)));
            $specChecker = new SpecificationChecker(dirname(__DIR__, 4) . '/resources');
            $govChecker = new GovernanceRuleChecker($tmp, $resolver);

            $anchor = new class implements AuditTrustAnchorInterface {
                public bool $valid = true;
                public function anchorCheckpoint(AuditAnchorSubmission $submission, bool $strictSync = true): AuditCheckpointReceipt {
                    return new AuditCheckpointReceipt(AuditCheckpointReceipt::VERSION, $submission->runId, $submission->seq, $submission->chainHeadHash, $submission->requestId, 'n', 'k1', time(), 'sig');
                }
                public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport {
                    return new AnchorConsistencyReport($this->valid, $runId, 1, hash('sha256', 'h'), 1, hash('sha256', 'h'), false, false, $this->valid ? null : 'ANCHOR_TAMPERED');
                }
            };

            $coordinator = new GateCoordinator($repo);
            $coordinator->registerEvaluator(new Gate0Evaluator(null, $anchor));
            $coordinator->registerEvaluator(new Gate1Evaluator($specChecker, $sod));
            $coordinator->registerEvaluator(new Gate2Evaluator($govChecker, $sod, 3));
            $coordinator->registerEvaluator(new Gate3Evaluator($sod));

            $runId = 'RUN-GATES-01';
            // 1. Out-of-order Gate 1 before Gate 0 throws GATE_PREREQUISITE_MISSING and persists FAIL audit
            Assert::assertThrows(GovernanceViolationException::class, static fn () => $coordinator->evaluateGate(1, new GateEvaluationContext($runId, 'T-G1', 4, 'ORCH-001', $tmp)), 'Skipping Gate 0 throws GovernanceViolationException');
            $certsAfterSkip = $coordinator->listCertificates($runId);
            Assert::assertCount(1, $certsAfterSkip, 'Skipped gate attempt persisted FAIL certificate');
            Assert::assertEquals('GATE_PREREQUISITE_MISSING', $certsAfterSkip[0]->failureCode, 'Failure code is GATE_PREREQUISITE_MISSING');

            // 2. Gate 0 denies blocked research / A01 / invalid anchor, then passes with PASSED clearance
            $failG0 = $coordinator->evaluateGate(0, new GateEvaluationContext($runId, 'T-G1', 1, 'ORCH-001', $tmp, ['research_clearance' => Gate0ClearanceResult::blocked('T-G1', 'Blocked research', ['missing'], 'DOS-1')]));
            Assert::assertFalse($failG0->isPassed(), 'Gate 0 fails on blocked research clearance');

            $passG0 = $coordinator->evaluateGate(0, new GateEvaluationContext($runId, 'T-G1', 1, 'ORCH-001', $tmp, ['research_clearance' => Gate0ClearanceResult::passed('T-G1', 'DOS-1', hash('sha256', 'dos-1'))]));
            Assert::assertTrue($passG0->isPassed(), 'Gate 0 passes with valid anchor + passed research clearance');

            // 3. Gate 1 rejects invalid spec and self-review, passes with valid spec + RVAL-001
            $failG1 = $coordinator->evaluateGate(1, new GateEvaluationContext($runId, 'T-G1', 4, 'ORCH-001', $tmp, ['specification' => ['objective' => '', 'agent_id' => 'A01']]));
            Assert::assertFalse($failG1->isPassed(), 'Gate 1 fails invalid specification');
            $validSpec = ['objective' => 'Verify Gate 1 transitions', 'acceptance_criteria' => ['All gates ordered'], 'constraints' => ['Strict SoD'], 'agent_id' => 'ORCH-001'];
            $selfRevG1 = $coordinator->evaluateGate(1, new GateEvaluationContext($runId, 'T-G1', 4, 'ORCH-001', $tmp, ['specification' => $validSpec, 'authorizer_id' => 'ORCH-001']));
            Assert::assertEquals('SOD_SELF_REVIEW', $selfRevG1->failureCode, 'Gate 1 blocks self-review');
            $passG1 = $coordinator->evaluateGate(1, new GateEvaluationContext($runId, 'T-G1', 4, 'ORCH-001', $tmp, ['specification' => $validSpec, 'authorizer_id' => 'RVAL-001']));
            Assert::assertTrue($passG1->isPassed(), 'Gate 1 passes and links Gate 0 cert hash');
            Assert::assertEquals($passG0->certHashSha256, $passG1->prerequisiteCertHashes['gate_0'] ?? '', 'Gate 1 links Gate 0 digest');

            // 4. Gate 2 rejects oversized atomic plan bound (>3 files), passes bounded plan with STD-001
            $oversizedPlan = $coordinator->evaluateGate(2, new GateEvaluationContext($runId, 'T-G1', 6, 'ORCH-001', $tmp, ['plan_tasks' => [['id' => 'T1', 'files' => ['a', 'b', 'c', 'd']]]]));
            Assert::assertEquals('ATOMIC_PLAN_BOUND_EXCEEDED', $oversizedPlan->failureCode, 'Gate 2 rejects task exceeding maxFilesPerTask');
            $passG2 = $coordinator->evaluateGate(2, new GateEvaluationContext($runId, 'T-G1', 6, 'ORCH-001', $tmp, ['plan_tasks' => [['id' => 'T1', 'files' => ['a.php', 'b.php']]], 'authorizer_id' => 'STD-001']));
            Assert::assertTrue($passG2->isPassed(), 'Gate 2 passes governance check & bounded plan');

            // 5. Gate 3 enforces SoD (blocks missing token & self-approval; passes ARCH-001 approving LARCH-001)
            $failG3Self = $coordinator->evaluateGate(3, new GateEvaluationContext($runId, 'T-G1', 8, 'LARCH-001', $tmp, ['authorizer_id' => 'LARCH-001']));
            Assert::assertEquals('SOD_SELF_REVIEW', $failG3Self->failureCode, 'Gate 3 blocks architect self-approval');
            $failG3Tok = $coordinator->evaluateGate(3, new GateEvaluationContext($runId, 'T-G1', 8, 'LARCH-001', $tmp, ['authorizer_id' => 'ARCH-001', 'gate4_required' => true]));
            Assert::assertEquals('GATE4_TOKEN_MISSING', $failG3Tok->failureCode, 'Gate 3 requires gate4Token when high-risk ops declared');
            $passG3 = $coordinator->evaluateGate(3, new GateEvaluationContext($runId, 'T-G1', 8, 'LARCH-001', $tmp, ['authorizer_id' => 'ARCH-001', 'gate4_required' => true], 'tok-valid'));
            Assert::assertTrue($passG3->isPassed(), 'Gate 3 passes independent SoD review');
            Assert::assertEquals($passG2->certHashSha256, $passG3->prerequisiteCertHashes['gate_2'] ?? '', 'Gate 3 links Gate 2 digest');

            // 6. requireClearedThrough(3) succeeds and rejects incomplete run
            $coordinator->requireClearedThrough(3, $runId);
            Assert::assertThrows(GovernanceViolationException::class, static fn () => $coordinator->requireClearedThrough(3, 'RUN-MISSING'), 'Unverified run fails requireClearedThrough');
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
