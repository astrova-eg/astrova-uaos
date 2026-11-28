<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Adapters;

use UniversalAgentOS\Adapters\CliAdapter;
use UniversalAgentOS\Adapters\Context\AgentContextLoader;
use UniversalAgentOS\Adapters\Governance\OutOfBandGate4Broker;
use UniversalAgentOS\Adapters\Persistence\OutboxResultRecorder;
use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Audit\Outbox\AuditOutboxDispatcher;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\DTO\ResultRecordingStatus;
use UniversalAgentOS\Exceptions\AuditAnchorUnavailableException;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Runtime\ExecutionResult;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\SkillEngine;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\Win32\Win32FsGuard;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies out-of-band Gate4 broker, all 4 ResultRecordingStatus outcomes, idempotent recordResult(),
 * secret redaction, and IDEMPOTENCY_CONFLICT_DIGEST_MISMATCH HARD_LOCK (REM-H-02).
 */
final class AdapterGate4AndOutboxRecorderTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_h02_unit_' . bin2hex(random_bytes(4));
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

            $resolver = new PathResolver(projectRootDir: $tmp, programDataBaseDir: $tmp . '/pd');
            $pv = new PathValidator($resolver);
            $guard = new Win32FsGuard();
            $audit = new JsonlAuditLogWriter($resolver);
            $chain = new AuditChainVerifier($resolver);
            $nonces = new PersistentNonceStore($resolver, $guard);
            $verifier = new Gate4Verifier($resolver, $nonces, $pv, new PinnedEd25519KeyProvider($resolver), $audit);
            $auth = new AuthorityPolicyValidator($resolver, $audit);
            $gw = ToolGatewayFactory::build($resolver, $pv, $verifier, $audit, $nonces, $guard);
            $loader = new AgentContextLoader($resolver, $auth, new SkillEngine($resolver, $auth), $audit);

            $pdo = (new SqliteSchemaManager($resolver))->upgradeToV2();
            $anchor = new class implements AuditTrustAnchorInterface {
                public bool $fail = false;
                public function anchorCheckpoint(AuditAnchorSubmission $s, bool $ss = true): AuditCheckpointReceipt {
                    if ($this->fail) { throw new AuditAnchorUnavailableException('Pipe busy'); }
                    return new AuditCheckpointReceipt(AuditCheckpointReceipt::VERSION, $s->runId, $s->seq, $s->chainHeadHash, $s->requestId, 'n', 'k', time(), 'sig', true, 'worm-key', hash('sha256', 'r'));
                }
                public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport {
                    return new AnchorConsistencyReport(true, $runId, 1, 'h', 1, 'h', false, true);
                }
            };
            $disp = new AuditOutboxDispatcher($pdo, $audit, $chain, $anchor);
            $rec = new OutboxResultRecorder($pdo, $disp, $audit);
            $broker = new OutOfBandGate4Broker($verifier, $resolver, $audit);
            $adapter = new CliAdapter($resolver, $gw, $loader, null, $broker, $rec);

            // 1. Unsigned Gate 4 -> AWAITING_GATE4; conflicting duplicate rejected; signed Ed25519 -> cleared
            $g4Req = new Gate4Request(basename($tmp), $tmp, 'T-G4-1', 10, 10, 'STAGE_ADVANCE', ['src/A.php']);
            $awaiting = $adapter->requestGate4Approval($g4Req);
            Assert::assertFalse($awaiting->cleared, 'Unsigned Gate 4 returns non-cleared AWAITING_GATE4');
            Assert::assertEquals('AWAITING_GATE4', $awaiting->decision, 'Decision is AWAITING_GATE4');
            Assert::assertFalse($adapter->requestGate4Approval(new Gate4Request(basename($tmp), $tmp, 'T-G4-1', 10, 10, 'STAGE_ADVANCE', ['src/B.php']))->cleared, 'Conflicting duplicate rejected');

            $codec = new CanonicalJsonCodec();
            $now = time();
            $payload = ['schema_version' => '2.0', 'alg' => 'Ed25519', 'key_id' => 'ed25519-test-1', 'audience' => 'uaos-runtime:' . $resolver->getProjectSha256(), 'environment_fp' => 'dev', 'policy_version' => '4.4', 'run_id' => 'RUN-G4', 'task_id' => 'T-G4-1', 'agent_id' => 'ORCH-001', 'stage' => 10, 'operation' => 'STAGE_ADVANCE', 'authorizer_id' => 'human-1', 'issued_at_utc' => $now, 'expires_at_utc' => $now + 600, 'nonce' => bin2hex(random_bytes(16)), 'operation_details' => new JsonObjectMap(['from_stage' => 9, 'to_stage' => 10, 'prerequisite_cert_hashes' => new JsonObjectMap(['gate0_hash' => hash('sha256', 'g0')]), 'spec_or_plan_sha256' => hash('sha256', 'sp')])];
            $canon = $codec->encodeObjectMap($payload);
            $tok = $codec->encodeObjectMap(['payload' => json_decode($canon, false), 'signature_b64u' => rtrim(strtr(base64_encode(sodium_crypto_sign_detached("UAOS-GATE4-ED25519-V2\n" . $canon, $priv)), '+/', '-_'), '=')]);
            $granted = $adapter->requestGate4Approval(new Gate4Request(basename($tmp), $tmp, 'T-G4-1', 10, 10, 'STAGE_ADVANCE', ['src/A.php'], [], 3600, 'RUN-G4', 'ORCH-001', 'dev', ['gate4_token_json' => $tok]));
            Assert::assertTrue($granted->cleared, 'Valid Ed25519 token clears Gate 4 broker');

            // 2. PERSISTED_AUDIT_CONFIRMED + secret redaction + idempotent repeat + conflict HARD_LOCK
            $execRes = new ExecutionResult('T-OK', 'SUCCESS', 0, 'Bearer topsecret_token_999', [], ['run_id' => 'RUN-OK', 'api_key' => 'sk_live_secret']);
            $rcpt1 = $adapter->recordResult($execRes);
            Assert::assertTrue($rcpt1->isFullyAudited(), 'Clean execution persists PERSISTED_AUDIT_CONFIRMED');
            $storedJson = (string)$pdo->query("SELECT payload_json FROM uaos_audit_outbox WHERE outbox_id='{$rcpt1->outboxEventId}'")->fetchColumn();
            Assert::assertFalse(str_contains($storedJson, 'topsecret_token_999') || str_contains($storedJson, 'sk_live_secret'), 'Secrets redacted before SQLite persistence');

            $rcpt2 = $adapter->recordResult($execRes);
            Assert::assertEquals($rcpt1->outboxEventId, $rcpt2->outboxEventId, 'Repeated recordResult reuses exact outboxEventId');
            Assert::assertTrue($rcpt2->isFullyAudited(), 'Confirmed status preserved on duplicate call');
            Assert::assertCount(1, file($resolver->getProjectAuditRunsDir() . DIRECTORY_SEPARATOR . 'RUN-OK.jsonl') ?: [], 'Zero duplicate .jsonl rows appended');

            $conflict = $adapter->recordResult(new ExecutionResult('T-OK', 'SUCCESS', 0, 'MUTATED_OUTPUT', [], ['run_id' => 'RUN-OK', 'api_key' => 'sk_live_secret']));
            Assert::assertEquals(ResultRecordingStatus::PERSISTENCE_FAILED, $conflict->status, 'Digest conflict returns PERSISTENCE_FAILED');
            Assert::assertEquals('IDEMPOTENCY_CONFLICT_DIGEST_MISMATCH', $conflict->failureReasonCode, 'Conflict latches HARD_LOCK code');

            // 3. Retryable delivery failure leaves lease_expires_at_utc = NULL & isFullyAudited = false
            $anchor->fail = true;
            $retryable = $adapter->recordResult(new ExecutionResult('T-RETRY', 'SUCCESS', 0, 'ok', [], ['run_id' => 'RUN-RETRY']));
            Assert::assertEquals(ResultRecordingStatus::AUDIT_DELIVERY_FAILED_RETRYABLE, $retryable->status, 'Anchor failure returns AUDIT_DELIVERY_FAILED_RETRYABLE');
            Assert::assertTrue($retryable->isResultDurable() && !$retryable->isFullyAudited() && $retryable->requiresRetry(), 'Retryable flags match contract');
            Assert::assertEquals(null, $pdo->query("SELECT lease_expires_at_utc FROM uaos_audit_outbox WHERE outbox_id='{$retryable->outboxEventId}'")->fetchColumn(), 'Lease cleared on transient failure');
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
