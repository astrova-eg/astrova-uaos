<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Integration\Runtime;

use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeFactory;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Runtime\RunStateRepository;
use UniversalAgentOS\Runtime\StageOutcomeMapper;
use UniversalAgentOS\Runtime\TaskEnvelope;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies full Stage 1-10 Section 11 Orchestrator transitions: AWAITING_GATE4 pause,
 * signed Gate 4 + zero-skip VerificationRunner + Gate 5 closure, crash recovery, and HARD_LOCK (REM-B-03).
 */
final class OrchestratorStateMachineTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_sm_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');
        file_put_contents($tmp . '/index.php', "<?php\ndeclare(strict_types=1);\n");

        $container = null;
        try {
            $kp = sodium_crypto_sign_keypair();
            $priv = sodium_crypto_sign_secretkey($kp);
            file_put_contents($tmp . '/.agent-os/.secrets/public/trusted-keys.json', json_encode([
                'keys' => [['key_id' => 'ed25519-test-1', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL', 'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($kp)), 'status' => 'active']],
            ]));

            $anchor = new class implements AuditTrustAnchorInterface {
                public bool $tamper = false;
                public function anchorCheckpoint(AuditAnchorSubmission $s, bool $ss = true): AuditCheckpointReceipt {
                    return new AuditCheckpointReceipt(AuditCheckpointReceipt::VERSION, $s->runId, $s->seq, $s->chainHeadHash, $s->requestId, 'n', 'k', time(), 's', true);
                }
                public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport {
                    return new AnchorConsistencyReport(!$this->tamper, $runId, 1, 'h', 1, 'h', false, !$this->tamper, $this->tamper ? 'HARD_LOCK' : null);
                }
            };

            $factory = new UaosRuntimeFactory();
            $container = $factory->createContainer('runner', $tmp, ['trust_anchor' => $anchor]);
            /** @var Orchestrator $orch */
            $orch = $container->get(Orchestrator::class);
            /** @var RunStateRepository $states */
            $states = $container->get(RunStateRepository::class);

            // 1. Stage 10 without Gate 4 signature halts cleanly at AWAITING_GATE4 (never fake SUCCESS)
            $paused = $orch->execute(new TaskEnvelope('T-SM-1', 'Fix minor typo in README', 'ORCH-001', 10, [], ['run_id' => 'RUN-SM-PAUSE']));
            Assert::assertEquals(StageOutcomeMapper::STATE_AWAITING_GATE4, $paused->status, 'Stage 10 without token pauses at AWAITING_GATE4');
            Assert::assertEquals(StageOutcomeMapper::STATE_AWAITING_GATE4, $states->findRun('RUN-SM-PAUSE')?->status, 'DB run persisted AWAITING_GATE4');

            // 2. Full Stage 10 run with valid Ed25519 token + real php -l SYNTAX_CHECK closes CLOSED_VERIFIED
            $res = $container->get(\UniversalAgentOS\Contracts\PathResolverInterface::class);
            $codec = new CanonicalJsonCodec();
            $now = time();
            $canon = $codec->encodeObjectMap(['schema_version' => '2.0', 'alg' => 'Ed25519', 'key_id' => 'ed25519-test-1', 'audience' => 'uaos-runtime:' . $res->getProjectSha256(), 'environment_fp' => 'dev', 'policy_version' => '4.4', 'run_id' => 'RUN-SM-OK', 'task_id' => 'T-SM-OK', 'agent_id' => 'LCOR-001', 'stage' => 10, 'operation' => 'STAGE_ADVANCE', 'authorizer_id' => 'human-1', 'issued_at_utc' => $now, 'expires_at_utc' => $now + 600, 'nonce' => bin2hex(random_bytes(16)), 'operation_details' => new JsonObjectMap(['from_stage' => 9, 'to_stage' => 10, 'prerequisite_cert_hashes' => new JsonObjectMap(['g3' => hash('sha256', 'g3')]), 'spec_or_plan_sha256' => hash('sha256', 'sp')])]);
            $tok = $codec->encodeObjectMap(['payload' => json_decode($canon, false), 'signature_b64u' => rtrim(strtr(base64_encode(sodium_crypto_sign_detached("UAOS-GATE4-ED25519-V2\n" . $canon, $priv)), '+/', '-_'), '=')]);

            $ok = $orch->execute(new TaskEnvelope('T-SM-OK', 'Fix minor typo in README', 'LCOR-001', 10, [], [
                'run_id' => 'RUN-SM-OK',
                'gate4_token' => $tok,
                'gate4_inputs' => ['environment_fp' => 'dev'],
                'verification_categories' => [VerificationCategory::SYNTAX_CHECK],
            ]));
            Assert::assertTrue($ok->isSuccess(), 'Full Gate 0-5 + real VerificationRunner + Outbox closes verified');
            Assert::assertEquals(StageOutcomeMapper::STATE_CLOSED_VERIFIED, $states->findRun('RUN-SM-OK')?->status, 'DB status is CLOSED_VERIFIED');

            // 3. Crash recovery transitions EXECUTING -> INTERRUPTED_CRASH_RECOVERY & anchor tamper -> HARD_LOCK
            $repo = $container->get(\UniversalAgentOS\Contracts\TaskRunRepositoryInterface::class);
            $repo->saveRun(new \UniversalAgentOS\DTO\TaskRunRecord('RUN-CRASH-SM', 'T-SM-C', 'LCOR-001', StageOutcomeMapper::STATE_EXECUTING, 9));
            $recov = $orch->resumeInterrupted('RUN-CRASH-SM');
            Assert::assertEquals(StageOutcomeMapper::STATE_INTERRUPTED_CRASH_RECOVERY, $recov->status, 'In-flight run transitions to INTERRUPTED_CRASH_RECOVERY');

            $anchor->tamper = true;
            $locked = $orch->execute(new TaskEnvelope('T-SM-LOCK', 'Fix minor typo in README', 'LCOR-001', 5, [], ['run_id' => 'RUN-SM-LOCK']));
            Assert::assertEquals(StageOutcomeMapper::STATE_HARD_LOCK, $locked->status, 'Anchor tamper transitions run to HARD_LOCK');
        } finally {
            $container?->shutdown();
            gc_collect_cycles();
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
            @rmdir($tmp);
        }
    }
}
