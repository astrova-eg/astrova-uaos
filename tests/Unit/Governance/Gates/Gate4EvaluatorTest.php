<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Governance\Gates;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\GateEvaluationContext;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\Governance\Gates\Gate4Evaluator;
use UniversalAgentOS\Governance\Gates\Gate4SignatureVerifier;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToctouCommitGuard;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\Win32\Win32FsGuard;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies Gate4Evaluator rejection of UNANCHORED_TAIL, REMOTE_WORM_UNREPLICATED, HARD_LOCK,
 * forged/replayed tokens, and TOCTOU file drift (REM-D-03).
 */
final class Gate4EvaluatorTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_g4eval_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');
        file_put_contents($tmp . '/target.php', 'original bytes');

        $pdo = null;
        try {
            $kp = sodium_crypto_sign_keypair();
            $priv = sodium_crypto_sign_secretkey($kp);
            file_put_contents($tmp . '/.agent-os/.secrets/public/trusted-keys.json', json_encode([
                'keys' => [['key_id' => 'ed25519-test-1', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL', 'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($kp)), 'status' => 'active']],
            ]));
            $resolver = new PathResolver(projectRootDir: $tmp);
            $pdo = (new SqliteSchemaManager($resolver))->upgradeToV2();
            $pv = new PathValidator($resolver);
            $audit = new JsonlAuditLogWriter($resolver);
            $nonces = new PersistentNonceStore($resolver, new Win32FsGuard());
            $verifier = new Gate4Verifier($resolver, $nonces, $pv, new PinnedEd25519KeyProvider($resolver), $audit);
            $toctou = new ToctouCommitGuard($resolver, new Win32FsGuard(), $nonces, new SqliteTaskRunRepository($pdo), $audit);

            $anchor = new class implements AuditTrustAnchorInterface {
                public AnchorConsistencyReport $report;
                public function __construct() { $this->report = new AnchorConsistencyReport(true, 'R-4', 1, 'h', 1, 'h', false, true); }
                public function anchorCheckpoint(AuditAnchorSubmission $s, bool $ss = true): AuditCheckpointReceipt {
                    return new AuditCheckpointReceipt(AuditCheckpointReceipt::VERSION, $s->runId, $s->seq, $s->chainHeadHash, $s->requestId, 'n', 'k', time(), 'sig', true);
                }
                public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport { return $this->report; }
            };

            $eval = new Gate4Evaluator(new Gate4SignatureVerifier($verifier), $anchor, $toctou, true);
            $mkTok = static function (string $keyId = 'ed25519-test-1') use ($resolver, $priv): string {
                $codec = new CanonicalJsonCodec();
                $now = time();
                $canon = $codec->encodeObjectMap(['schema_version' => '2.0', 'alg' => 'Ed25519', 'key_id' => $keyId, 'audience' => 'uaos-runtime:' . $resolver->getProjectSha256(), 'environment_fp' => 'dev', 'policy_version' => '4.4', 'run_id' => 'R-4', 'task_id' => 'T-4', 'agent_id' => 'ORCH-001', 'stage' => 10, 'operation' => 'STAGE_ADVANCE', 'authorizer_id' => 'human-1', 'issued_at_utc' => $now, 'expires_at_utc' => $now + 600, 'nonce' => bin2hex(random_bytes(16)), 'operation_details' => new JsonObjectMap(['from_stage' => 9, 'to_stage' => 10, 'prerequisite_cert_hashes' => new JsonObjectMap(['g3' => hash('sha256', 'g3')]), 'spec_or_plan_sha256' => hash('sha256', 'sp')])]);
                $sig = rtrim(strtr(base64_encode(sodium_crypto_sign_detached("UAOS-GATE4-ED25519-V2\n" . $canon, $priv)), '+/', '-_'), '=');
                return $codec->encodeObjectMap(['payload' => json_decode($canon, false), 'signature_b64u' => $sig]);
            };

            // 1. Anchor state rejections: HARD_LOCK, UNANCHORED_TAIL, REMOTE_WORM_UNREPLICATED
            $anchor->report = new AnchorConsistencyReport(false, 'R-4', 1, 'h', 0, null, false, false, 'HARD_LOCK');
            Assert::assertEquals('HARD_LOCK', $eval->evaluate(new GateEvaluationContext('R-4', 'T-4', 10, 'ORCH-001', $tmp, [], $mkTok()))->failureCode, 'Rejects HARD_LOCK');
            $anchor->report = new AnchorConsistencyReport(true, 'R-4', 2, 'h', 1, 'h', true, true);
            Assert::assertEquals('UNANCHORED_TAIL', $eval->evaluate(new GateEvaluationContext('R-4', 'T-4', 10, 'ORCH-001', $tmp, [], $mkTok()))->failureCode, 'Rejects UNANCHORED_TAIL');
            $anchor->report = new AnchorConsistencyReport(true, 'R-4', 1, 'h', 1, 'h', false, false);
            Assert::assertEquals('REMOTE_WORM_UNREPLICATED', $eval->evaluate(new GateEvaluationContext('R-4', 'T-4', 10, 'ORCH-001', $tmp, [], $mkTok()))->failureCode, 'Rejects REMOTE_WORM_UNREPLICATED');

            // 2. TOCTOU hash drift rejection + valid pass + replay nonce rejection
            $anchor->report = new AnchorConsistencyReport(true, 'R-4', 1, 'h', 1, 'h', false, true);
            $staleTok = $mkTok();
            $drift = $eval->evaluate(new GateEvaluationContext('R-4', 'T-4', 10, 'ORCH-001', $tmp, ['environment_fp' => 'dev', 'toctou_targets' => [['path' => $tmp . '/target.php', 'mode' => 'overwrite', 'expected_hash' => hash('sha256', 'stale')]]], $staleTok));
            Assert::assertEquals('TOCTOU_CONFLICT', $drift->failureCode, 'Detects TOCTOU base hash drift before returning PASS');
            Assert::assertEquals('GATE4_SIGNATURE_INVALID', $eval->evaluate(new GateEvaluationContext('R-4', 'T-4', 10, 'ORCH-001', $tmp, ['environment_fp' => 'dev'], $staleTok))->failureCode, 'Consumed nonce replay rejected cleanly');

            $freshOk = $eval->evaluate(new GateEvaluationContext('R-4', 'T-4', 10, 'ORCH-001', $tmp, ['environment_fp' => 'dev', 'toctou_targets' => [['path' => $tmp . '/target.php', 'mode' => 'overwrite', 'expected_hash' => hash_file('sha256', $tmp . '/target.php')]]], $mkTok()));
            Assert::assertTrue($freshOk->isPassed(), 'Clean anchor + WORM + Ed25519 + TOCTOU hash match grants Gate 4 PASS');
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
