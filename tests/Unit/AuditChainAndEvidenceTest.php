<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit;

use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\AuditWriteException;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Exceptions\NonceReplayException;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Security\EvidenceCollector;
use UniversalAgentOS\Security\Gate4PayloadValidator;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies REM-F-01 hash-chained audit logs, EvidenceCollector continuity, and Gate4 auditing.
 */
class AuditChainAndEvidenceTest
{
    public static function run(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_audit_f01_' . bin2hex(random_bytes(4));
        mkdir($tmpDir . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmpDir . '/.agent-os/state', 0755, true);
        file_put_contents($tmpDir . '/composer.json', '{}');

        try {
            $resolver = new PathResolver(projectRootDir: $tmpDir, programDataBaseDir: $tmpDir . '/pd');
            $writer = new JsonlAuditLogWriter($resolver);
            $verifier = new AuditChainVerifier($resolver);

            self::testSubSessionResumeContinuity($resolver, $writer, $verifier);
            self::testSingleByteTamperAndTruncation($resolver, $verifier);
            self::testFailClosedOnUnwritableLog($resolver, $writer);
            self::testGate4MandatoryAuditLogging($resolver, $writer, $verifier, $tmpDir);
        } finally {
            self::recursiveRemove($tmpDir);
        }
    }

    private static function testSubSessionResumeContinuity(
        PathResolver $resolver,
        JsonlAuditLogWriter $writer,
        AuditChainVerifier $verifier
    ): void {
        $runId = 'RUN-RESUME-01';
        $c1 = new EvidenceCollector($resolver, $writer);
        $c1->startSession($runId, 'ORCH-001', 'dept-a', 'cli');
        $c1->recordEvent('stage_step', 'app/A.php', 'PERMITTED', ['api_key' => 'secret123']);
        $c1->endSession('PAUSED', 'Paused at stage 4');
        Assert::assertCount(1, $c1->getEvents($runId), 'Events retained after endSession');

        // Resume in fresh EvidenceCollector instance without wiping seq=0..2
        $c2 = new EvidenceCollector($resolver, $writer);
        $c2->startSession($runId, 'DEV-001', 'dept-b', 'cli');
        $c2->recordEvent('stage_step', 'app/B.php', 'PERMITTED', ['nested' => ['token' => 'tok999']]);
        $c2->endSession('SUCCESS', 'Resumed and completed');

        $report = $verifier->verifyRunLog($runId);
        Assert::assertTrue($report->valid, 'Resumed audit hash chain verifies cleanly');
        Assert::assertEquals(5, $report->highestLocalSeq, 'Continuous seq=0..5 across 2 sessions');

        $lines = file($resolver->getProjectAuditRunsDir() . "/{$runId}.jsonl", FILE_IGNORE_NEW_LINES) ?: [];
        Assert::assertCount(6, $lines, 'Exactly 6 continuous hash-chained JSONL records persisted');
        foreach ($lines as $idx => $line) {
            $row = json_decode($line, true);
            Assert::assertEquals($idx, (int)$row['seq'], "Monotonic seq={$idx}");
        }
        $row1 = json_decode($lines[1], true);
        Assert::assertEquals('[REDACTED]', $row1['payload']['details']['api_key'], 'Secret redacted in JSONL');
    }

    private static function testSingleByteTamperAndTruncation(
        PathResolver $resolver,
        AuditChainVerifier $verifier
    ): void {
        $logPath = $resolver->getProjectAuditRunsDir() . '/RUN-RESUME-01.jsonl';
        $tamperedPath = $resolver->getProjectAuditRunsDir() . '/RUN-TAMPER-01.jsonl';
        $lines = file($logPath) ?: [];
        $lines[2] = str_replace('"PERMITTED"', '"PERMITTAD"', $lines[2]);
        file_put_contents($tamperedPath, implode('', $lines));

        $caught = false;
        try {
            $verifier->verifyRunLog('RUN-TAMPER-01');
        } catch (AuditTamperException $e) {
            $caught = str_contains($e->getMessage(), AuditTamperException::CODE_AUDIT_TAMPER_DETECTED);
        }
        Assert::assertTrue($caught, '1-byte tamper in seq=2 throws AUDIT_TAMPER_DETECTED');

        $truncPath = $resolver->getProjectAuditRunsDir() . '/RUN-TRUNC-01.jsonl';
        file_put_contents($truncPath, $lines[0] . substr($lines[1], 0, 20));
        Assert::assertThrows(AuditTamperException::class, fn () => $verifier->verifyRunLog('RUN-TRUNC-01'), 'Truncated tail line fails verification');
    }

    private static function testFailClosedOnUnwritableLog(PathResolver $resolver, JsonlAuditLogWriter $writer): void
    {
        $path = $resolver->getProjectAuditRunsDir() . '/RUN-READONLY.jsonl';
        $writer->appendEvent('RUN-READONLY', 'INIT', ['ok' => true]);
        chmod($path, 0444);
        try {
            Assert::assertThrows(AuditWriteException::class, fn () => $writer->appendEvent('RUN-READONLY', 'FAIL_ME', ['a' => 1]), 'Read-only log throws AuditWriteException');
        } finally {
            @chmod($path, 0666);
        }
    }

    private static function testGate4MandatoryAuditLogging(
        PathResolver $resolver,
        JsonlAuditLogWriter $writer,
        AuditChainVerifier $verifier,
        string $tmpDir
    ): void {
        $kp = sodium_crypto_sign_keypair();
        file_put_contents($tmpDir . '/.agent-os/.secrets/public/trusted-keys.json', json_encode([
            'keys' => [['key_id' => 'k-audit', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL', 'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($kp)), 'status' => 'active']],
        ]));
        $validator = new PathValidator($resolver);
        $nonceStore = new PersistentNonceStore($resolver);
        $gate4 = new Gate4Verifier($resolver, $nonceStore, $validator, new PinnedEd25519KeyProvider($resolver), $writer);
        $codec = new CanonicalJsonCodec();

        $now = time();
        $payload = [
            'schema_version' => '2.0', 'alg' => 'Ed25519', 'key_id' => 'k-audit',
            'audience' => 'uaos-runtime:' . $resolver->getProjectSha256(), 'environment_fp' => 'win64',
            'policy_version' => '4.4', 'run_id' => 'RUN-G4-AUD', 'task_id' => 'T-G4', 'agent_id' => 'ORCH-001',
            'stage' => 10, 'operation' => 'STAGE_ADVANCE', 'authorizer_id' => 'human',
            'issued_at_utc' => $now, 'expires_at_utc' => $now + 300, 'nonce' => bin2hex(random_bytes(16)),
            'operation_details' => new JsonObjectMap([
                'from_stage' => 9, 'to_stage' => 10,
                'prerequisite_cert_hashes' => new JsonObjectMap([]),
                'spec_or_plan_sha256' => hash('sha256', 'plan'),
            ]),
        ];
        $canon = $codec->encodeObjectMap($payload);
        $sig = sodium_crypto_sign_detached(Gate4PayloadValidator::DOMAIN_PREFIX . $canon, sodium_crypto_sign_secretkey($kp));
        $token = json_encode(['payload' => json_decode($canon), 'signature_b64u' => sodium_bin2base64($sig, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING)]);

        $req = new Gate4Request(basename($tmpDir), $tmpDir, 'T-G4', 10, 10, 'STAGE_ADVANCE', [], [], 3600, 'RUN-G4-AUD', 'ORCH-001', 'win64');
        Assert::assertTrue($gate4->verifyToken((string)$token, $req)->cleared, 'Valid Gate4 clears and audits');
        Assert::assertThrows(NonceReplayException::class, fn () => $gate4->verifyToken((string)$token, $req), 'Replay audited before throw');
        Assert::assertThrows(Gate4VerificationException::class, fn () => $gate4->verifyToken('{"bad":true}', $req), 'Rejection audited before throw');

        $report = $verifier->verifyRunLog('RUN-G4-AUD');
        Assert::assertEquals(2, $report->highestLocalSeq, 'Grant + replay + reject all chained in RUN-G4-AUD');
    }

    private static function recursiveRemove(string $dir): void
    {
        if (!is_dir($dir)) return;
        foreach (scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') continue;
            $p = $dir . DIRECTORY_SEPARATOR . $item;
            is_dir($p) ? self::recursiveRemove($p) : @unlink($p);
        }
        @rmdir($dir);
    }
}
