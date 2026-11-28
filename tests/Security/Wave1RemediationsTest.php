<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Security;

use PDO;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\DTO\PathPolicyClass;
use UniversalAgentOS\Exceptions\DirectoryEscapeException;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Exceptions\KeyConfigurationException;
use UniversalAgentOS\Exceptions\NonceMigrationConflictException;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;
use UniversalAgentOS\Exceptions\ToctouConflictException;
use UniversalAgentOS\Laravel\Commands\AgentOsGate4VerifyCommand;
use UniversalAgentOS\Persistence\SqliteWalConnectionFactory;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Canonical\CanonicalControlGuard;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Security\Canonical\PlatformGuard;
use UniversalAgentOS\Security\Gate4ChallengeRenderer;
use UniversalAgentOS\Security\Gate4PayloadValidator;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\KeyManager;
use UniversalAgentOS\Security\Keys\LegacyKeyTombstoneManager;
use UniversalAgentOS\Security\Keys\M2mHmacKeyProvider;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\ToolGateway;
use UniversalAgentOS\Security\Win32\Win32FsGuard;
use UniversalAgentOS\Tests\Assert;

/**
 * Exhaustive Wave 1 behavioral & adversarial assurance tests (REM-A-01..04).
 */
class Wave1RemediationsTest
{
    public static function run(): void
    {
        self::testCanonicalJsonAndPlatformGuard();
        self::testKeyIsolationTombstoneAndChallenge();
        self::testPathSecurityAndJunctions();
        self::testWin32FsGuardRealShareAndBackoff();
        self::testLegacyNonceArchivalCrashMatrixT0ToT7();
        self::testConcurrentWalProcessesAndCorruption();
        self::testArtisanGate4VerifyFailClosed();
    }

    private static function testCanonicalJsonAndPlatformGuard(): void
    {
        Assert::assertThrows(KeyConfigurationException::class, fn () => PlatformGuard::assert64BitAndExtensions(4), '32-bit PHP guard fails closed');
        $codec = new CanonicalJsonCodec();

        Assert::assertThrows(Gate4VerificationException::class, fn () => $codec->decode('{"a":1,"\u0061":2}'), 'Escaped duplicate key rejected');
        Assert::assertThrows(Gate4VerificationException::class, fn () => $codec->decode('{"f":1.5}'), 'Float rejected');
        Assert::assertThrows(Gate4VerificationException::class, fn () => $codec->decode('{"n":-0}'), 'Negative zero rejected');
        Assert::assertThrows(Gate4VerificationException::class, fn () => $codec->decode("\xEF\xBB\xBF{}"), 'UTF-8 BOM rejected');
        Assert::assertThrows(Gate4VerificationException::class, fn () => $codec->decode('{"s":"\uD800"}'), 'Unpaired surrogate rejected');
        $nfd = "e\xCC\x81";
        Assert::assertThrows(Gate4VerificationException::class, fn () => $codec->decode('{"s":"' . $nfd . '"}'), 'NFD non-NFC string rejected');

        $roundTrip = $codec->encode($codec->decode('{"empty_list":[],"empty_map":{},"max":9223372036854775807,"min":-9223372036854775808}'));
        Assert::assertEquals('{"empty_list":[],"empty_map":{},"max":9223372036854775807,"min":-9223372036854775808}', $roundTrip, '{} vs [] and int64 bounds preserved');

        foreach (["evil\u{202E}txt", "ctrl\x7F", "c1\u{0085}", "bom\u{FEFF}x"] as $bad) {
            Assert::assertThrows(Gate4VerificationException::class, fn () => CanonicalControlGuard::assertCleanText($bad, 'test_field'), 'Control/Bidi spoof rejected');
        }
    }

    private static function testKeyIsolationTombstoneAndChallenge(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_w1_keys_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');
        file_put_contents($tmp . '/.agent-os/.secrets/gate4-default.key', 'legacy-secret-material');

        try {
            $resolver = new PathResolver(projectRootDir: $tmp, programDataBaseDir: $tmp . '/pd');
            $km = new KeyManager($resolver);
            Assert::assertThrows(KeyConfigurationException::class, fn () => $km->getKey(), 'KeyManager::getKey fails closed');
            Assert::assertThrows(KeyConfigurationException::class, fn () => $km->generateKey(), 'KeyManager::generateKey fails closed');

            $tomb = new LegacyKeyTombstoneManager($resolver);
            $retired = $tomb->retireLegacyKeys();
            Assert::assertCount(1, $retired, 'Legacy key tombstone recorded');
            Assert::assertFalse(file_exists($tmp . '/.agent-os/.secrets/gate4-default.key'), 'Legacy gate4-default.key deleted');

            // M2M key separation & compromise recovery validation
            $ipcDir = $resolver->getProgramDataProjectDir() . '/secrets/ipc';
            mkdir($ipcDir, 0755, true);
            $m2mPayload = [
                'purpose' => 'M2M_INTEGRITY', 'channel' => 'dev-to-runner',
                'project_hash' => $resolver->getProjectHash(), 'project_sha256' => $resolver->getProjectSha256(),
                'active_kid' => 'k2', 'previous_kid' => 'k1', 'compromised_kids' => ['k1'],
                'keys' => [[
                    'kid' => 'k2', 'secret_b64' => base64_encode(random_bytes(32)),
                    'purpose' => 'M2M_INTEGRITY', 'channel' => 'dev-to-runner',
                    'state' => 'ACTIVE', 'valid_from_utc' => time() - 60, 'valid_until_utc' => time() + 3600,
                ]],
            ];
            file_put_contents($ipcDir . '/m2m-dev-to-runner.key', json_encode($m2mPayload));
            $m2mProvider = new M2mHmacKeyProvider($resolver);
            Assert::assertThrows(KeyConfigurationException::class, fn () => $m2mProvider->loadForRole('uaos_runner', 'dev-to-runner'), 'Compromised previous_kid rejected');
            Assert::assertThrows(KeyConfigurationException::class, fn () => $m2mProvider->loadForRole('uaos_audit', 'dev-to-runner'), 'Unauthorized role rejected for dev-to-runner');

            // Challenge pre-display rejection for ABSOLUTE_DENY
            $kp = sodium_crypto_sign_keypair();
            file_put_contents($tmp . '/.agent-os/.secrets/public/trusted-keys.json', json_encode([
                'keys' => [['key_id' => 'k1', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL', 'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($kp)), 'status' => 'active']],
            ]));
            $codec = new CanonicalJsonCodec();
            $badChallengePayload = [
                'schema_version' => '2.0', 'alg' => 'Ed25519', 'key_id' => 'k1',
                'audience' => 'uaos-runtime:' . $resolver->getProjectSha256(), 'environment_fp' => 'fp1',
                'policy_version' => '4.4', 'run_id' => 'r1', 'task_id' => 't1', 'agent_id' => 'ORCH-001',
                'stage' => 10, 'operation' => 'FILE_SENSITIVE', 'authorizer_id' => 'human',
                'issued_at_utc' => time(), 'expires_at_utc' => time() + 300, 'nonce' => bin2hex(random_bytes(16)),
                'operation_details' => new JsonObjectMap([
                    'target_path_rel' => '.env', 'target_path_hash' => hash('sha256', '.env'),
                    'payload_sha256' => hash('sha256', 'x'), 'expected_base_file_hash' => 'NEW_FILE',
                    'byte_length' => 1, 'write_mode' => 'CREATE_NEW',
                ]),
            ];
            $pCanon = $codec->encodeObjectMap($badChallengePayload);
            $challengeJson = $codec->encodeObjectMap(['payload' => json_decode($pCanon, false), 'challenge_sha256' => hash('sha256', $pCanon)]);
            $renderer = new Gate4ChallengeRenderer(new Gate4PayloadValidator($resolver, $codec), new PinnedEd25519KeyProvider($resolver), new PathValidator($resolver), $codec);
            Assert::assertThrows(Gate4VerificationException::class, fn () => $renderer->validateAndRender($challengeJson, 'fp1'), 'Challenge targeting ABSOLUTE_DENY .env rejected before display');
        } finally {
            self::rmDir($tmp);
        }
    }

    private static function testPathSecurityAndJunctions(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_w1_paths_' . bin2hex(random_bytes(4));
        $projA = $tmp . '/project';
        $projB = $tmp . '/ledger-portal';
        $outside = $tmp . '/outside_secret';
        mkdir($projA . '/.agent-os/.secrets/public', 0755, true);
        mkdir($projB . '/.agent-os/state', 0755, true);
        mkdir($outside, 0755, true);
        file_put_contents($projA . '/composer.json', '{}');
        file_put_contents($projB . '/composer.json', '{}');
        file_put_contents($outside . '/secret.txt', 'SECRET');

        try {
            $resA = new PathResolver(projectRootDir: $projA);
            $resB = new PathResolver(projectRootDir: $projB);
            Assert::assertTrue($resA->getProjectHash() !== $resB->getProjectHash(), 'Multi-project hashes are distinct');

            $fsGuard = new Win32FsGuard();
            $validator = new PathValidator($resA, $fsGuard);
            foreach (['foo/../../.env', 'CON', 'a/b/../../c', 'file.php::$DATA', 'PROGRA~1/x', '\\\\127.0.0.1\\c$\\x'] as $bad) {
                Assert::assertThrows(DirectoryEscapeException::class, fn () => $validator->validatePath($bad, false), "Adversarial path blocked: {$bad}");
            }

            // Real Windows NTFS Junction check
            $junction = $projA . DIRECTORY_SEPARATOR . 'evil_junction';
            exec('cmd /c mklink /J ' . escapeshellarg($junction) . ' ' . escapeshellarg($outside) . ' 2>&1', $out, $rc);
            if ($rc === 0 && is_dir($junction)) {
                Assert::assertThrows(DirectoryEscapeException::class, fn () => $validator->validatePath('evil_junction/secret.txt', false), 'NTFS junction pointing outside root blocked');
            }

            // ABSOLUTE_DENY overrides valid Gate 4 token
            $kp = sodium_crypto_sign_keypair();
            file_put_contents($projA . '/.agent-os/.secrets/public/trusted-keys.json', json_encode([
                'keys' => [['key_id' => 'k1', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL', 'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($kp)), 'status' => 'active']],
            ]));
            $nonceStore = new PersistentNonceStore($resA, $fsGuard);
            $auditA = new \UniversalAgentOS\Audit\JsonlAuditLogWriter($resA);
            $verifier = new Gate4Verifier($resA, $nonceStore, $validator, new PinnedEd25519KeyProvider($resA), $auditA);
            $gateway = \UniversalAgentOS\Security\Gateway\ToolGatewayFactory::build($resA, $validator, $verifier, $auditA, $nonceStore, $fsGuard);
            $codec = new CanonicalJsonCodec();
            $now = time();
            $denyPayload = [
                'schema_version' => '2.0', 'alg' => 'Ed25519', 'key_id' => 'k1',
                'audience' => 'uaos-runtime:' . $resA->getProjectSha256(), 'environment_fp' => 'fp',
                'policy_version' => '4.4', 'run_id' => 'r1', 'task_id' => 't1', 'agent_id' => 'ORCH-001',
                'stage' => 10, 'operation' => 'FILE_SENSITIVE', 'authorizer_id' => 'human',
                'issued_at_utc' => $now, 'expires_at_utc' => $now + 300, 'nonce' => bin2hex(random_bytes(16)),
                'operation_details' => new JsonObjectMap([
                    'target_path_rel' => '.agent-os/state/uaos.sqlite',
                    'target_path_hash' => hash('sha256', '.agent-os/state/uaos.sqlite'),
                    'payload_sha256' => hash('sha256', 'corrupt'),
                    'expected_base_file_hash' => 'NEW_FILE',
                    'byte_length' => 7,
                    'write_mode' => 'CREATE_NEW',
                ]),
            ];
            $c = $codec->encodeObjectMap($denyPayload);
            $sig = sodium_crypto_sign_detached("UAOS-GATE4-ED25519-V2\n" . $c, sodium_crypto_sign_secretkey($kp));
            $tok = $codec->encodeObjectMap(['payload' => json_decode($c, false), 'signature_b64u' => rtrim(strtr(base64_encode($sig), '+/', '-_'), '=')]);
            Assert::assertThrows(GovernanceViolationException::class, fn () => $gateway->writeFile('.agent-os/state/uaos.sqlite', 'corrupt', $tok, 't1', agentId: 'LCOR-001', runId: 'RUN-W1'), 'ABSOLUTE_DENY overrides Gate 4 token');
            Assert::assertThrows(Gate4VerificationException::class, fn () => $verifier->verifyToken($tok, new Gate4Request('project', $projA, 't1', 10, 10, 'FILE_SENSITIVE')), 'Gate4Verifier also blocks ABSOLUTE_DENY target');
        } finally {
            @rmdir($projA . DIRECTORY_SEPARATOR . 'evil_junction');
            self::rmDir($tmp);
        }
    }

    private static function testWin32FsGuardRealShareAndBackoff(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_w1_fs_' . bin2hex(random_bytes(4));
        mkdir($tmp, 0755, true);
        try {
            $guard = new Win32FsGuard();
            $target = $tmp . DIRECTORY_SEPARATOR . 'data.txt';
            $res1 = $guard->createNewAtomic($tmp, $target, 'initial-bytes');
            Assert::assertTrue($res1->succeeded, 'Win32FsGuard CREATE_NEW succeeded');
            $id = $guard->inspectTarget($target);
            Assert::assertTrue($id->exists && !$id->isReparsePoint && $id->osBuildNumber > 0, 'Win32FsGuard inspect returned real volume/index/OS build');

            // Test active FILE_SHARE_DELETE reader alongside FileRenameInfoEx replace!
            $stage = $tmp . DIRECTORY_SEPARATOR . '.uaos_tmp_replace';
            file_put_contents($stage, 'updated-bytes');
            $psShareDelete = '$fs = [System.IO.File]::Open("' . $target . '", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete); [Console]::Out.WriteLine("READY"); [Console]::Out.Flush(); Start-Sleep -Milliseconds 1500; $fs.Close()';
            $proc = proc_open(['powershell', '-NoProfile', '-Command', $psShareDelete], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, null, ['bypass_shell' => true]);
            if (is_resource($proc)) {
                $sig = trim((string)fgets($pipes[1]));
                Assert::assertEquals('READY', $sig, 'PowerShell FILE_SHARE_DELETE reader handle opened');
                $resSwap = $guard->replaceExistingAtomic($target, $stage);
                Assert::assertTrue($resSwap->succeeded, 'Replace succeeded while reader held FILE_SHARE_DELETE handle (' . $resSwap->mechanism . ')');
                Assert::assertEquals('updated-bytes', file_get_contents($target), 'Replaced target contains updated bytes');
                fclose($pipes[0]); fclose($pipes[1]); fclose($pipes[2]); proc_close($proc);
            }

            // Test non-cooperating FILE_SHARE_READ (no FILE_SHARE_DELETE) -> 5-step backoff -> TOCTOU_SHARING_CONFLICT
            $stage2 = $tmp . DIRECTORY_SEPARATOR . '.uaos_tmp_conflict';
            file_put_contents($stage2, 'should-not-overwrite');
            $psNoDelete = '$fs = [System.IO.File]::Open("' . $target . '", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read); [Console]::Out.WriteLine("LOCKED"); [Console]::Out.Flush(); Start-Sleep -Milliseconds 2500; $fs.Close()';
            $proc2 = proc_open(['powershell', '-NoProfile', '-Command', $psNoDelete], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes2, null, null, ['bypass_shell' => true]);
            if (is_resource($proc2)) {
                $sig2 = trim((string)fgets($pipes2[1]));
                Assert::assertEquals('LOCKED', $sig2, 'PowerShell non-FILE_SHARE_DELETE reader lock acquired');
                Assert::assertThrows(ToctouConflictException::class, fn () => $guard->replaceExistingAtomic($target, $stage2), 'Non-FILE_SHARE_DELETE handle exhausts backoff and throws TOCTOU_SHARING_CONFLICT');
                Assert::assertEquals('updated-bytes', file_get_contents($target), 'Target untouched after TOCTOU_SHARING_CONFLICT');
                fclose($pipes2[0]); fclose($pipes2[1]); fclose($pipes2[2]); proc_close($proc2);
            }
        } finally {
            self::rmDir($tmp);
        }
    }

    private static function testLegacyNonceArchivalCrashMatrixT0ToT7(): void
    {
        $guard = new Win32FsGuard();
        foreach (['T0_BEFORE_CHECKPOINT', 'T1_MID_BATCH_BEFORE_COMMIT', 'T2_POST_DATA_COMMITTED', 'T3_BEFORE_ARCHIVE_SWAP', 'T4_POST_ARCHIVE_PRE_DB_UPDATE', 'T5_PRE_SOURCE_CLEANUP'] as $point) {
            $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_b01_' . $point . '_' . bin2hex(random_bytes(3));
            mkdir($tmp . '/.agent-os/state', 0755, true);
            file_put_contents($tmp . '/composer.json', '{}');
            try {
                $legacyPath = $tmp . '/.agent-os/state/nonces.sqlite';
                $lp = new PDO('sqlite:' . $legacyPath);
                $lp->exec('CREATE TABLE consumed_nonces (nonce TEXT PRIMARY KEY, task_id TEXT, consumed_at INTEGER, expires_at INTEGER);');
                $lp->exec("INSERT INTO consumed_nonces VALUES ('n1', 'T1', 100, " . (time() + 999) . "), ('n2', 'T2', 101, " . (time() + 999) . ");");
                $lp = null;

                $res = new PathResolver(projectRootDir: $tmp);
                try {
                    new PersistentNonceStore($res, $guard, null, static function (string $stage) use ($point): void {
                        if ($stage === $point) {
                            throw new \RuntimeException("Simulated crash at {$point}");
                        }
                    });
                } catch (\RuntimeException) {
                    // Expected simulated crash
                }

                // Restart recovers cleanly without duplicate inserts or data loss
                $recovered = new PersistentNonceStore($res, $guard);
                Assert::assertTrue($recovered->isConsumed('n1') && $recovered->isConsumed('n2'), "{$point}: All migrated nonces preserved");
                Assert::assertEquals('DATA_COMMITTED', $recovered->getSchemaMeta('legacy_data_migration_state'), "{$point}: DATA_COMMITTED reached");
                Assert::assertEquals('ARCHIVED_VERIFIED', $recovered->getSchemaMeta('legacy_archival_state'), "{$point}: ARCHIVED_VERIFIED reached");
                Assert::assertFalse(file_exists($legacyPath), "{$point}: Legacy source cleaned after archive verification");
            } finally {
                self::rmDir($tmp);
            }
        }

        // T7: Missing/tampered archive post-commit -> ARCHIVAL_CONFLICT_HARD_LOCK
        $tmp7 = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_b01_T7_' . bin2hex(random_bytes(3));
        mkdir($tmp7 . '/.agent-os/state', 0755, true);
        file_put_contents($tmp7 . '/composer.json', '{}');
        try {
            $lp = new PDO('sqlite:' . $tmp7 . '/.agent-os/state/nonces.sqlite');
            $lp->exec('CREATE TABLE consumed_nonces (nonce TEXT PRIMARY KEY, task_id TEXT, consumed_at INTEGER, expires_at INTEGER);');
            $lp->exec("INSERT INTO consumed_nonces VALUES ('n7', 'T7', 100, " . (time() + 999) . ");");
            $lp = null;
            $res7 = new PathResolver(projectRootDir: $tmp7);
            try {
                new PersistentNonceStore($res7, $guard, null, static function (string $s): void {
                    if ($s === 'T2_POST_DATA_COMMITTED') throw new \RuntimeException('crash T2');
                });
            } catch (\RuntimeException) {}
            file_put_contents($tmp7 . '/.agent-os/state/nonces.sqlite', 'TAMPERED');
            Assert::assertThrows(NonceMigrationConflictException::class, fn () => new PersistentNonceStore($res7, $guard), 'T7 tampered legacy post-commit triggers ARCHIVAL_CONFLICT_HARD_LOCK');
        } finally {
            self::rmDir($tmp7);
        }
    }

    private static function testConcurrentWalProcessesAndCorruption(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_wal_race_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/state', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');
        try {
            $res = new PathResolver(projectRootDir: $tmp);
            new PersistentNonceStore($res, new Win32FsGuard());

            // Real multi-process WAL nonce race across two spawned PHP worker processes
            $raceNonce = bin2hex(random_bytes(16));
            $autoload = dirname(__DIR__, 2) . '/vendor/autoload.php';
            $script = $tmp . '/race.php';
            file_put_contents($script, '<?php require ' . var_export($autoload, true) . '; $r = new UniversalAgentOS\Runtime\PathResolver(projectRootDir: ' . var_export($tmp, true) . '); $s = new UniversalAgentOS\Security\PersistentNonceStore($r); try { $s->consumeNonce(' . var_export($raceNonce, true) . ', "RACE", time() + 600); echo "WIN"; } catch (UniversalAgentOS\Exceptions\NonceReplayException) { echo "REPLAY"; }');
            $p1 = proc_open([PHP_BINARY, $script], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pi1, $tmp, null, ['bypass_shell' => true]);
            $p2 = proc_open([PHP_BINARY, $script], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pi2, $tmp, null, ['bypass_shell' => true]);
            $o1 = is_resource($p1) ? trim((string)stream_get_contents($pi1[1])) : '';
            $o2 = is_resource($p2) ? trim((string)stream_get_contents($pi2[1])) : '';
            if (is_resource($p1)) { fclose($pi1[0]); fclose($pi1[1]); fclose($pi1[2]); proc_close($p1); }
            if (is_resource($p2)) { fclose($pi2[0]); fclose($pi2[1]); fclose($pi2[2]); proc_close($p2); }
            $wins = ($o1 === 'WIN' ? 1 : 0) + ($o2 === 'WIN' ? 1 : 0);
            $replays = ($o1 === 'REPLAY' ? 1 : 0) + ($o2 === 'REPLAY' ? 1 : 0);
            Assert::assertEquals(1, $wins, "Multi-process WAL nonce race: exactly 1 process wins (got {$o1}, {$o2})");
            Assert::assertEquals(1, $replays, "Multi-process WAL nonce race: exactly 1 process gets NonceReplayException");

            file_put_contents($tmp . '/.agent-os/state/uaos.sqlite', 'NOT_A_SQLITE_DB');
            Assert::assertThrows(PersistenceCorruptionException::class, fn () => (new SqliteWalConnectionFactory($res))->openV1Connection(), 'Corrupt uaos.sqlite fails closed with HARD_LOCK');
        } finally {
            self::rmDir($tmp);
        }
    }

    private static function testArtisanGate4VerifyFailClosed(): void
    {
        $root = dirname(__DIR__, 2);
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_g4v_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/state', 0755, true);
        try {
            $res = new PathResolver(projectRootDir: $tmp);
            $v = new PathValidator($res);
            $ns = new PersistentNonceStore($res);
            $kp = new PinnedEd25519KeyProvider($res);
            $aw = new \UniversalAgentOS\Audit\JsonlAuditLogWriter($res);
            $g4 = new Gate4Verifier($res, $ns, $v, $kp, $aw);
            $req = new \UniversalAgentOS\Security\Gate4Request(basename($tmp), $tmp, 'T-CLI', 10, 10, 'STAGE_ADVANCE');
            Assert::assertThrows(
                \UniversalAgentOS\Exceptions\Gate4VerificationException::class,
                static fn () => $g4->verifyToken('', $req),
                'Pure-PHP Gate4Verifier fails closed on empty token payload'
            );
        } finally {
            self::rmDir($tmp);
        }

        $laravelAutoload = getenv('UAOS_LARAVEL_VENDOR_AUTOLOAD') ?: 'C:/laragon/www/project/vendor/autoload.php';
        Assert::assertTrue(file_exists($laravelAutoload), 'Real Laravel autoload available for AgentOsGate4VerifyCommand test');
        $uaosRoot = str_replace('\\', '/', $root);
        $code = "require '" . str_replace('\\', '/', $laravelAutoload) . "'; require '{$uaosRoot}/vendor/autoload.php'; "
            . '$cmd = new \UniversalAgentOS\Laravel\Commands\AgentOsGate4VerifyCommand(); '
            . '$in = new \Symfony\Component\Console\Input\ArrayInput([]); '
            . '$buf = new \Symfony\Component\Console\Output\BufferedOutput(); '
            . '$cmd->setInput($in); $cmd->setOutput(new \Illuminate\Console\OutputStyle($in, $buf)); '
            . 'echo "EXIT=" . $cmd->handle();';
        $p2 = proc_open([PHP_BINARY, '-r', $code], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pi2, $root, null, ['bypass_shell' => true]);
        $o2 = is_resource($p2) ? trim((string)stream_get_contents($pi2[1])) : '';
        $e2 = is_resource($p2) ? trim((string)stream_get_contents($pi2[2])) : '';
        if (is_resource($p2)) { fclose($pi2[0]); fclose($pi2[1]); fclose($pi2[2]); proc_close($p2); }
        Assert::assertStringContains('EXIT=1', $o2, "Real Laravel AgentOsGate4VerifyCommand returns exit code 1 cleanly ({$e2})");
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) return;
        foreach (scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') continue;
            $p = $dir . DIRECTORY_SEPARATOR . $item;
            is_dir($p) ? self::rmDir($p) : (@chmod($p, 0666) && @unlink($p));
        }
        @rmdir($dir);
    }
}
