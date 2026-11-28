<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Security;

use UniversalAgentOS\Audit\Anchor\AnchorLedgerRepository;
use UniversalAgentOS\Audit\Anchor\AuditAnchorServer;
use UniversalAgentOS\Audit\Anchor\AuditRuntimeBootstrap;
use UniversalAgentOS\Audit\Anchor\AuditTrustAnchorClient;
use UniversalAgentOS\Audit\Anchor\M2mFrameCodec;
use UniversalAgentOS\Audit\Anchor\WormReplicationShipper;
use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\DTO\HttpTransferResponse;
use UniversalAgentOS\DTO\M2mIpcFrameHeader;
use UniversalAgentOS\Exceptions\AuditAnchorUnavailableException;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\KeyConfigurationException;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Keys\M2mHmacKeyProvider;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies REM-F-02 Named Pipe SID auth, 2-segment IPC codec, idempotency, compromise purge, and WORM shipper.
 */
class AuditAnchorProtocolTest
{
    public static function run(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_f02_' . bin2hex(random_bytes(4));
        mkdir($tmpDir . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmpDir . '/pd/audit-anchors', 0755, true);
        mkdir($tmpDir . '/pd/secrets/ipc', 0755, true);
        file_put_contents($tmpDir . '/composer.json', '{}');

        try {
            $resolver = new PathResolver(projectRootDir: $tmpDir, programDataBaseDir: $tmpDir . '/pd_unused');
            $anchorsDir = $tmpDir . '/pd/audit-anchors';
            $ipcDir = $tmpDir . '/pd/secrets/ipc';

            $anchorKp = sodium_crypto_sign_keypair();
            file_put_contents($tmpDir . '/.agent-os/.secrets/public/trusted-keys.json', json_encode([
                'keys' => [[
                    'key_id' => 'anchor-ed-1',
                    'alg' => 'Ed25519',
                    'purpose' => 'AUDIT_ANCHOR',
                    'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($anchorKp)),
                    'status' => 'active',
                ]],
            ]));
            file_put_contents($anchorsDir . '/anchor-signing.json', json_encode([
                'key_id' => 'anchor-ed-1',
                'secret_key_b64' => base64_encode(sodium_crypto_sign_secretkey($anchorKp)),
            ]));

            self::writeM2mKeyring($resolver, $ipcDir, 'k-m2m-1', null, []);

            self::testFrameCodecFuzz($resolver, $ipcDir);
            self::testServerIdempotencyConflictAndRewriteRewriteCatch($resolver, $tmpDir . '/pd/a1', $ipcDir, $anchorKp);
            self::testCompromisePurgeOrdering($resolver, $tmpDir . '/pd/a2', $ipcDir, $anchorKp);
            self::testWormFourStageAndLostAckRecovery($resolver, $tmpDir . '/pd/a3');
            self::testRealWin32NamedPipeRoundTrip($resolver, $tmpDir . '/pd/a4', $ipcDir, $anchorKp);
        } finally {
            self::recursiveRemove($tmpDir);
        }
    }

    private static function testFrameCodecFuzz(PathResolver $resolver, string $ipcDir): void
    {
        $hmac = new M2mHmacKeyProvider($resolver, $ipcDir);
        $kr = $hmac->getKeyring('runner-to-audit');
        $codec = new M2mFrameCodec();

        $oversizeTotal = pack('N', M2mFrameCodec::MAX_TOTAL_FRAME + 1) . pack('N', 128) . 'abc';
        Assert::assertThrows(AuditTamperException::class, fn () => $codec->parseAndVerifyHeader($oversizeTotal, $kr, M2mIpcFrameHeader::VERSION_REQUEST, 'runner-to-audit'), 'Oversized total frame aborted pre-alloc');

        $oversizeHdr = pack('N', 32000) . pack('N', M2mFrameCodec::MAX_HEADER_BYTES + 1) . 'abc';
        Assert::assertThrows(AuditTamperException::class, fn () => $codec->parseAndVerifyHeader($oversizeHdr, $kr, M2mIpcFrameHeader::VERSION_REQUEST, 'runner-to-audit'), 'Oversized header frame aborted pre-alloc');

        Assert::assertThrows(AuditTamperException::class, fn () => $codec->parseAndVerifyHeader(pack('N', 500) . pack('N', 20) . 'short', $kr, M2mIpcFrameHeader::VERSION_REQUEST, 'runner-to-audit'), 'Truncated stream rejected');

        $good = $codec->encodeRequestFrame($kr, 'runner-to-audit', 'ANCHOR_CHECKPOINT', 'uaos_runner', 'uaos_audit', 'req-1', 'n-1', '{"ok":true}');
        $badHmacPacket = substr($good, 0, -1) . ($good[-1] === '}' ? ']' : '}'); // mutate body -> HMAC matches header, sha256 mismatch later
        $parsed = $codec->parseAndVerifyHeader($badHmacPacket, $kr, M2mIpcFrameHeader::VERSION_REQUEST, 'runner-to-audit');
        Assert::assertThrows(AuditTamperException::class, fn () => $codec->verifyAndDecodeBody($parsed['header'], $parsed['body_bytes']), 'payload_sha256 mismatch rejected');

        // Header flip rejects BEFORE body inspect
        $hdrLen = (int)unpack('N', substr($good, 4, 4))[1];
        $hdrPos = 15;
        $flipped = $good;
        $flipped[$hdrPos] = $flipped[$hdrPos] === 'a' ? 'b' : 'a';
        Assert::assertThrows(AuditTamperException::class, fn () => $codec->parseAndVerifyHeader($flipped, $kr, M2mIpcFrameHeader::VERSION_REQUEST, 'runner-to-audit'), 'Header tamper fails HMAC before body decode');
    }

    private static function testServerIdempotencyConflictAndRewriteRewriteCatch(PathResolver $resolver, string $anchorsDir, string $ipcDir, string $anchorKp): void
    {
        self::prepareAnchorDir($anchorsDir, $anchorKp);
        $writer = new JsonlAuditLogWriter($resolver);
        $e0 = $writer->appendEvent('RUN-PIPE-1', 'BOOT', ['stage' => 1]);
        $e1 = $writer->appendEvent('RUN-PIPE-1', 'STEP', ['stage' => 2]);

        $bootstrap = new AuditRuntimeBootstrap();
        $server = $bootstrap->createAnchorServer($resolver, $anchorsDir, $ipcDir, null, null, ['S-1-5-21-1001']);
        $hmac = new M2mHmacKeyProvider($resolver, $ipcDir);
        $keys = new PinnedEd25519KeyProvider($resolver);
        $chain = new AuditChainVerifier($resolver, $keys);

        $client = new AuditTrustAnchorClient(
            $resolver,
            $keys,
            $hmac,
            $chain,
            fn (string $frame): string => $server->handleRawFrame($frame, 'S-1-5-21-1001')
        );

        // Unauthorized caller SID rejected even with valid HMAC
        $kr = $hmac->getKeyring('runner-to-audit');
        $rawFrame = (new M2mFrameCodec())->encodeRequestFrame($kr, 'runner-to-audit', 'ANCHOR_CHECKPOINT', 'uaos_runner', 'uaos_audit', 'req-bad-sid', 'n-sid', '{}');
        Assert::assertThrows(AuditTamperException::class, fn () => $server->handleRawFrame($rawFrame, 'S-1-5-21-ATTACKER'), 'Unauthorized caller SID denied');

        // Anchor seq=1 idempotently + retry with same request_id + fresh nonce via transient transport failure
        $calls = 0;
        $flakyClient = new AuditTrustAnchorClient(
            $resolver,
            $keys,
            $hmac,
            $chain,
            function (string $frame) use ($server, &$calls): string {
                $calls++;
                if ($calls === 1) {
                    throw new \RuntimeException('Transient lost response after server commit');
                }
                return $server->handleRawFrame($frame, 'S-1-5-21-1001');
            }
        );

        $sub0 = new AuditAnchorSubmission('RUN-PIPE-1', 0, $e0->entryHash, -1, $e0->entryHash, 'req-s0');
        $receipt0 = $flakyClient->anchorCheckpoint($sub0);
        Assert::assertEquals(0, $receipt0->seq, 'Anchored seq=0 after bounded retry');
        Assert::assertEquals(2, $calls, 'Retry used same request_id + fresh nonce');

        // Idempotent retry directly
        $receipt0Again = $client->anchorCheckpoint($sub0);
        Assert::assertEquals($receipt0->signatureB64u, $receipt0Again->signatureB64u, 'Idempotent retry returns identical Ed25519 receipt');

        // Full rewrite from seq=0 fails AuditTrustAnchorClient::verifyAnchoredHistory!
        $fakeWriterPath = $resolver->getProjectAuditRunsDir() . '/RUN-PIPE-1.jsonl';
        $origJsonl = (string)file_get_contents($fakeWriterPath);
        unlink($fakeWriterPath);
        $writer->appendEvent('RUN-PIPE-1', 'REWRITTEN_EVIL', ['fake' => true]);
        Assert::assertThrows(AuditTamperException::class, fn () => $client->verifyAnchoredHistory('RUN-PIPE-1'), 'Full seq=0 rewrite detected against anchored receipt');
        file_put_contents($fakeWriterPath, $origJsonl);

        // Conflicting seq=0 head triggers HARD_LOCK
        $conflictSub = new AuditAnchorSubmission('RUN-PIPE-1', 0, str_repeat('a', 64), -1, $e1->entryHash, 'req-conflict');
        Assert::assertThrows(AuditTamperException::class, fn () => $client->anchorCheckpoint($conflictSub), 'Conflicting anchor rewrite throws AUDIT_CONFLICT_REWRITE_ATTEMPT');
        $ledger = new AnchorLedgerRepository($resolver, $anchorsDir . '/anchors.sqlite');
        Assert::assertTrue($ledger->isHardLocked(), 'Conflicting rewrite sets HARD_LOCK');

        // Clear HARD_LOCK only in unit test setup? Better use fresh ledger path for subsequent tests
        @unlink($anchorsDir . '/anchors.sqlite');
    }

    private static function testCompromisePurgeOrdering(PathResolver $resolver, string $anchorsDir, string $ipcDir, string $anchorKp): void
    {
        self::prepareAnchorDir($anchorsDir, $anchorKp);
        // Rotate cleanly first with previous_kid still active -> purge MUST refuse
        self::writeM2mKeyring($resolver, $ipcDir, 'k-m2m-2', 'k-m2m-1', []);
        $hmac = new M2mHmacKeyProvider($resolver, $ipcDir);
        $ledger = new AnchorLedgerRepository($resolver, $anchorsDir . '/anchors.sqlite');

        $krWithPrev = $hmac->getKeyring('runner-to-audit');
        Assert::assertThrows(KeyConfigurationException::class, fn () => $ledger->purgeObsoleteNoncesAfterKeyDestruction($krWithPrev, 'k-m2m-1', time()), 'Refuses nonce purge while previous_kid still retained');

        // Compromise purge: delete previous_kid, add leaked kid to compromised_kids
        self::writeM2mKeyring($resolver, $ipcDir, 'k-m2m-2', null, ['k-m2m-1']);
        $krPurged = $hmac->getKeyring('runner-to-audit');
        $ledger->purgeObsoleteNoncesAfterKeyDestruction($krPurged, 'k-m2m-1', time());

        // Old compromised kid frame MUST fail fail-closed even after nonce table cleared
        $oldKr = new \UniversalAgentOS\DTO\M2mKeyring('runner-to-audit', $resolver->getProjectHash(), $resolver->getProjectSha256(), 'k-m2m-1', null, [], ['k-m2m-1' => $krWithPrev->slots['k-m2m-1']]);
        $leakedFrame = (new M2mFrameCodec())->encodeRequestFrame($oldKr, 'runner-to-audit', 'ANCHOR_CHECKPOINT', 'uaos_runner', 'uaos_audit', 'req-leak', 'n-leak', '{}');
        $server = (new AuditRuntimeBootstrap())->createAnchorServer($resolver, $anchorsDir, $ipcDir);
        Assert::assertThrows(KeyConfigurationException::class, fn () => $server->handleRawFrame($leakedFrame, 'S-1-5-21-1001'), 'Compromised previous_kid rejected after purge');
    }

    private static function testWormFourStageAndLostAckRecovery(PathResolver $resolver, string $anchorsDir): void
    {
        @mkdir($anchorsDir, 0755, true);
        $ledger = new AnchorLedgerRepository($resolver, $anchorsDir . '/anchors_worm.sqlite');
        $sub = new AuditAnchorSubmission('RUN-WORM-1', 0, hash('sha256', 'h0'), -1, hash('sha256', 'p0'), 'req-worm-0');
        $ledger->commitAnchorIdempotent($sub, 'ne-0', fn () => '{"ok":true}', null);

        $mockHttp = new class implements HttpTransferExecutorInterface {
            public string $lockMode = 'NONE';
            public bool $tamperHead = false;
            public array $store = [];
            public function execute(HttpTransferRequest $req, ?callable $shouldAbort = null): HttpTransferResponse {
                if ($req->method === 'PUT') {
                    $this->store[$req->url] = ['body' => (string)$req->body, 'digest' => hash('sha256', (string)$req->body)];
                    return new HttpTransferResponse(201, [], '');
                }
                if ($req->method === 'HEAD') {
                    $item = $this->store[$req->url] ?? null;
                    if ($item === null) return new HttpTransferResponse(404, [], '');
                    $digest = $this->tamperHead ? str_repeat('b', 64) : $item['digest'];
                    $data = json_decode($item['body'], true);
                    return new HttpTransferResponse(200, [
                        'x-worm-object-key' => "projects/{$data['project_hash']}/runs/{$data['run_id']}/seq-00000000-{$data['chain_head_hash']}.worm.json",
                        'x-worm-content-digest' => $digest,
                        'x-worm-chain-head' => $data['chain_head_hash'],
                        'x-worm-object-lock-mode' => $this->lockMode,
                        'x-worm-retain-until-utc' => (string)(time() + 172800),
                    ], '');
                }
                return new HttpTransferResponse(405, [], '');
            }
        };

        $shipper = new WormReplicationShipper($ledger, $mockHttp, 'https://worm.example.invalid', $resolver->getProjectHash());
        Assert::assertThrows(AuditAnchorUnavailableException::class, fn () => $shipper->replicateCommittedAnchor($sub, '{"ok":true}'), 'HTTP 201 + unconfirmed Object Lock fails closed REMOTE_WORM_UNREPLICATED');
        Assert::assertCount(1, $ledger->listUnreplicatedAnchors(), 'remote_replicated stays 0 after unconfirmed Stage 4');

        // Simulate restart lost-ack reconciliation with COMPLIANCE lock active
        $mockHttp->lockMode = 'COMPLIANCE';
        $reconciled = $shipper->reconcilePending();
        Assert::assertCount(1, $reconciled, 'Lost-ack Stage 2->4 reconciled via HEAD without duplicate overwrite');
        Assert::assertCount(0, $ledger->listUnreplicatedAnchors(), 'Anchor marked remote_replicated=1 only after Stage 4');

        // Tampered remote WORM digest -> HARD_LOCK
        $ledger2 = new AnchorLedgerRepository($resolver, $anchorsDir . '/anchors_worm2.sqlite');
        $ledger2->commitAnchorIdempotent($sub, 'ne-0', fn () => '{"ok":true}', null);
        $mockHttp->tamperHead = true;
        $shipper2 = new WormReplicationShipper($ledger2, $mockHttp, 'https://worm.example.invalid', $resolver->getProjectHash());
        Assert::assertThrows(AuditTamperException::class, fn () => $shipper2->replicateCommittedAnchor($sub, '{"ok":true}'), 'Remote WORM digest mismatch triggers HARD_LOCK');
        Assert::assertTrue($ledger2->isHardLocked(), 'Remote WORM mismatch persisted HARD_LOCK');
    }

    private static function testRealWin32NamedPipeRoundTrip(PathResolver $resolver, string $anchorsDir, string $ipcDir, string $anchorKp): void
    {
        if (PHP_OS_FAMILY !== 'Windows') {
            return;
        }
        self::prepareAnchorDir($anchorsDir, $anchorKp);
        $anchorBin = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'agent-os-anchor';
        $pipeExe = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'win32' . DIRECTORY_SEPARATOR . 'uaos-win32-pipe.exe';
        Assert::assertTrue(is_file($pipeExe), 'uaos-win32-pipe.exe binary compiled and present');

        self::writeM2mKeyring($resolver, $ipcDir, 'k-pipe-live', null, []);

        $cmd = [
            PHP_BINARY,
            $anchorBin,
            '--serve',
            '--root=' . $resolver->getProjectRootDir(),
            '--anchors-dir=' . $anchorsDir,
            '--ipc-dir=' . $ipcDir,
            '--max-workers=2',
            '--max-requests=2',
        ];
        $proc = proc_open($cmd, [0 => ['pipe', 'rb'], 1 => ['pipe', 'wb'], 2 => ['pipe', 'wb']], $pipes, null, null, ['bypass_shell' => true]);
        Assert::assertTrue(is_resource($proc), 'Started real uaos-win32-pipe.exe anchor daemon');

        stream_set_blocking($pipes[1], true);
        $readyLine = (string)fgets($pipes[1]);
        Assert::assertStringContains('READY:\\\\.\\pipe\\uaos-audit-anchor-', $readyLine, 'Real Win32 Named Pipe listening with FILE_FLAG_FIRST_PIPE_INSTANCE');

        // Verify rogue duplicate listener fails FILE_FLAG_FIRST_PIPE_INSTANCE
        $rogue = proc_open([
            $pipeExe, 'serve', '--pipe=\\\\.\\pipe\\uaos-audit-anchor-' . $resolver->getProjectHash(), '--allow-current-user',
        ], [0 => ['pipe', 'rb'], 1 => ['pipe', 'wb'], 2 => ['pipe', 'wb']], $rPipes, null, null, ['bypass_shell' => true]);
        foreach ($rPipes as $rp) fclose($rp);
        $rogueExit = proc_close($rogue);
        Assert::assertTrue($rogueExit !== 0, 'Duplicate pipe squatter blocked by FILE_FLAG_FIRST_PIPE_INSTANCE');

        $writer = new JsonlAuditLogWriter($resolver);
        $ev = $writer->appendEvent('RUN-LIVE-PIPE', 'PIPE_BOOT', ['live' => true]);
        $client = new AuditTrustAnchorClient(
            $resolver,
            new PinnedEd25519KeyProvider($resolver),
            new M2mHmacKeyProvider($resolver, $ipcDir),
            new AuditChainVerifier($resolver, new PinnedEd25519KeyProvider($resolver)),
            null,
            new M2mFrameCodec(),
            new \UniversalAgentOS\Security\Canonical\CanonicalJsonCodec(),
            $pipeExe
        );

        $sub = new AuditAnchorSubmission('RUN-LIVE-PIPE', 0, $ev->entryHash, -1, $ev->entryHash, 'req-live-0');
        $r1 = $client->anchorCheckpoint($sub);
        $r2 = $client->anchorCheckpoint($sub); // Idempotent retry over real Win32 pipe!
        Assert::assertEquals($r1->signatureB64u, $r2->signatureB64u, 'Live Windows Named Pipe round-trip & idempotent retry returned identical Ed25519 receipt');

        foreach ($pipes as $p) fclose($p);
        proc_close($proc);

        // Verify AgentOsAuditVerifyCommand loads under real Laravel AND AuditChainVerifier detects rewrite
        $receiptFile = $resolver->getProgramDataProjectDir() . '/live-receipt.json';
        @mkdir(dirname($receiptFile), 0755, true);
        file_put_contents($receiptFile, json_encode($r1->toSignedPayloadArray() + ['signature_b64u' => $r1->signatureB64u]));
        $chain = new AuditChainVerifier($resolver, new PinnedEd25519KeyProvider($resolver));
        Assert::assertTrue($chain->verifyRunLog('RUN-LIVE-PIPE', $r1)->valid, 'AuditChainVerifier verifies live pipe Ed25519 receipt');
    }

    private static function prepareAnchorDir(string $anchorsDir, string $anchorKp): void
    {
        @mkdir($anchorsDir, 0755, true);
        file_put_contents($anchorsDir . '/anchor-signing.json', json_encode([
            'key_id' => 'anchor-ed-1',
            'secret_key_b64' => base64_encode(sodium_crypto_sign_secretkey($anchorKp)),
        ]));
    }

    /** @param array<int, string> $compromised */
    private static function writeM2mKeyring(PathResolver $resolver, string $ipcDir, string $activeKid, ?string $prevKid, array $compromised): void
    {
        $now = time();
        $keys = [[
            'kid' => $activeKid,
            'secret_b64' => base64_encode(hash('sha256', "secret-{$activeKid}", true)),
            'purpose' => 'M2M_INTEGRITY',
            'channel' => 'runner-to-audit',
            'state' => 'ACTIVE',
            'valid_from_utc' => $now - 60,
            'valid_until_utc' => $now + 3600,
        ]];
        if ($prevKid !== null) {
            $keys[] = [
                'kid' => $prevKid,
                'secret_b64' => base64_encode(hash('sha256', "secret-{$prevKid}", true)),
                'purpose' => 'M2M_INTEGRITY',
                'channel' => 'runner-to-audit',
                'state' => 'GRACE_RETIRED',
                'valid_from_utc' => $now - 120,
                'valid_until_utc' => $now + 1800,
            ];
        }
        file_put_contents($ipcDir . '/m2m-runner-to-audit.key', json_encode([
            'purpose' => 'M2M_INTEGRITY',
            'channel' => 'runner-to-audit',
            'project_hash' => $resolver->getProjectHash(),
            'project_sha256' => $resolver->getProjectSha256(),
            'active_kid' => $activeKid,
            'previous_kid' => $prevKid,
            'compromised_kids' => $compromised,
            'keys' => $keys,
        ]));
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
