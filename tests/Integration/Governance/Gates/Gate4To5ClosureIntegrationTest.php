<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Integration\Governance\Gates;

use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Audit\Outbox\ResultAuditReconciler;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\GateEvaluationContext;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\DTO\VerificationRunResult;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;
use UniversalAgentOS\Governance\Gates\Gate0Evaluator;
use UniversalAgentOS\Governance\Gates\Gate1Evaluator;
use UniversalAgentOS\Governance\Gates\Gate2Evaluator;
use UniversalAgentOS\Governance\Gates\Gate3Evaluator;
use UniversalAgentOS\Governance\Gates\Gate4Evaluator;
use UniversalAgentOS\Governance\Gates\Gate4SignatureVerifier;
use UniversalAgentOS\Governance\Gates\Gate5ClosureEvaluator;
use UniversalAgentOS\Governance\Gates\Gate5EvidenceChecklist;
use UniversalAgentOS\Governance\Gates\GateCoordinator;
use UniversalAgentOS\Governance\SoD\SodPolicyValidator;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\Win32\Win32FsGuard;
use UniversalAgentOS\Tests\Assert;
use UniversalAgentOS\Validation\GovernanceRuleChecker;
use UniversalAgentOS\Validation\SpecificationChecker;
use UniversalAgentOS\Verification\VerificationRunRepository;

/**
 * End-to-end Gate 0 -> 1 -> 2 -> 3 -> 4 -> 5 pipeline integration test in SQLite (REM-D-03).
 */
final class Gate4To5ClosureIntegrationTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_g05_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');

        $pdo = null;
        try {
            $kp = sodium_crypto_sign_keypair();
            $priv = sodium_crypto_sign_secretkey($kp);
            file_put_contents($tmp . '/.agent-os/.secrets/public/trusted-keys.json', json_encode([
                'keys' => [['key_id' => 'ed25519-test-1', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL', 'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($kp)), 'status' => 'active']],
            ]));

            $resolver = new PathResolver(projectRootDir: $tmp);
            $pdo = (new SqliteSchemaManager($resolver))->upgradeToV2();
            $taskRuns = new SqliteTaskRunRepository($pdo);
            $audit = new JsonlAuditLogWriter($resolver);
            $sod = new SodPolicyValidator($resolver, $audit, null, new AgentRoleIndex($resolver, new AuthorityMatrixLoader($resolver)));
            $vRepo = new VerificationRunRepository($taskRuns);

            $anchor = new class implements AuditTrustAnchorInterface {
                public function anchorCheckpoint(AuditAnchorSubmission $s, bool $ss = true): AuditCheckpointReceipt {
                    return new AuditCheckpointReceipt(AuditCheckpointReceipt::VERSION, $s->runId, $s->seq, $s->chainHeadHash, $s->requestId, 'n', 'k', time(), 'sig', true);
                }
                public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport {
                    return new AnchorConsistencyReport(true, $runId, 1, 'h', 1, 'h', false, true);
                }
            };
            $g4Ver = new Gate4Verifier($resolver, new PersistentNonceStore($resolver), new PathValidator($resolver), new PinnedEd25519KeyProvider($resolver), $audit);

            $coord = new GateCoordinator($taskRuns);
            $coord->registerEvaluator(new Gate0Evaluator(null, $anchor));
            $coord->registerEvaluator(new Gate1Evaluator(new SpecificationChecker(dirname(__DIR__, 4) . '/resources'), $sod));
            $coord->registerEvaluator(new Gate2Evaluator(new GovernanceRuleChecker($tmp, $resolver), $sod));
            $coord->registerEvaluator(new Gate3Evaluator($sod));
            $coord->registerEvaluator(new Gate4Evaluator(new Gate4SignatureVerifier($g4Ver), $anchor));
            $coord->registerEvaluator(new Gate5ClosureEvaluator(new Gate5EvidenceChecklist($vRepo), new GovernanceRuleChecker($tmp, $resolver), $anchor, $sod, new ResultAuditReconciler($pdo, new AuditChainVerifier($resolver), $anchor)));

            $runId = 'RUN-FULL-05';
            Assert::assertThrows(GovernanceViolationException::class, static fn () => $coord->evaluateGate(4, new GateEvaluationContext($runId, 'T-05', 10, 'LCOR-001', $tmp)), 'Gate 4 skipped before Gate 3 throws');

            Assert::assertTrue($coord->evaluateGate(0, new GateEvaluationContext($runId, 'T-05', 2, 'ORCH-001', $tmp, ['research_clearance' => Gate0ClearanceResult::passed('T-05', 'D-05', hash('sha256', 'd'))]))->isPassed(), 'G0 pass');
            Assert::assertTrue($coord->evaluateGate(1, new GateEvaluationContext($runId, 'T-05', 4, 'ORCH-001', $tmp, ['specification' => ['objective' => 'Ship feature', 'acceptance_criteria' => ['A'], 'constraints' => ['B'], 'agent_id' => 'ORCH-001'], 'authorizer_id' => 'RVAL-001']))->isPassed(), 'G1 pass');
            Assert::assertTrue($coord->evaluateGate(2, new GateEvaluationContext($runId, 'T-05', 6, 'ORCH-001', $tmp, ['plan_tasks' => [['id' => 'P1', 'files' => ['a.php']]], 'authorizer_id' => 'STD-001']))->isPassed(), 'G2 pass');
            Assert::assertTrue($coord->evaluateGate(3, new GateEvaluationContext($runId, 'T-05', 8, 'LARCH-001', $tmp, ['authorizer_id' => 'ARCH-001']))->isPassed(), 'G3 pass');

            $codec = new CanonicalJsonCodec();
            $now = time();
            $canon = $codec->encodeObjectMap(['schema_version' => '2.0', 'alg' => 'Ed25519', 'key_id' => 'ed25519-test-1', 'audience' => 'uaos-runtime:' . $resolver->getProjectSha256(), 'environment_fp' => 'dev', 'policy_version' => '4.4', 'run_id' => $runId, 'task_id' => 'T-05', 'agent_id' => 'LCOR-001', 'stage' => 10, 'operation' => 'STAGE_ADVANCE', 'authorizer_id' => 'human-1', 'issued_at_utc' => $now, 'expires_at_utc' => $now + 600, 'nonce' => bin2hex(random_bytes(16)), 'operation_details' => new JsonObjectMap(['from_stage' => 9, 'to_stage' => 10, 'prerequisite_cert_hashes' => new JsonObjectMap(['g3' => hash('sha256', 'g3')]), 'spec_or_plan_sha256' => hash('sha256', 'sp')])]);
            $tok = $codec->encodeObjectMap(['payload' => json_decode($canon, false), 'signature_b64u' => rtrim(strtr(base64_encode(sodium_crypto_sign_detached("UAOS-GATE4-ED25519-V2\n" . $canon, $priv)), '+/', '-_'), '=')]);
            $c4 = $coord->evaluateGate(4, new GateEvaluationContext($runId, 'T-05', 10, 'LCOR-001', $tmp, ['environment_fp' => 'dev'], $tok));
            Assert::assertTrue($c4->isPassed(), 'Gate 4 clears and links Gate 3 digest');

            foreach (VerificationCategory::cases() as $i => $cat) {
                $vRepo->save(new VerificationRunResult("V05-{$i}", $runId, $cat, 'PASSED', 3, 0, 0, 0, hash('sha256', 'ok'), 'ok', 5, gmdate('Y-m-d\TH:i:s\Z')));
            }
            $c5 = $coord->evaluateGate(5, new GateEvaluationContext($runId, 'T-05', 13, 'LCOR-001', $tmp, ['authorizer_id' => 'AUD-008']));
            Assert::assertTrue($c5->isPassed(), 'Gate 5 clears cleanly with full chain');
            $coord->requireClearedThrough(5, $runId);
            Assert::assertCount(7, $coord->listCertificates($runId), '1 blocked skip + 6 passed certificates (Gate 0..5) persisted');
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
