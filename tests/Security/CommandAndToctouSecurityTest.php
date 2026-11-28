<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Security;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\DTO\ValidatedCommand;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Exceptions\NonceReplayException;
use UniversalAgentOS\Exceptions\ToctouConflictException;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Security\Command\CommandPolicyValidator;
use UniversalAgentOS\Security\Command\ExecutableIntegrityVerifier;
use UniversalAgentOS\Security\Command\ProcessRunner;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToctouCrashReconciler;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\PreWrite\PreWriteContentGuard;
use UniversalAgentOS\Security\Win32\Win32FsGuard;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies REM-E-01 (Command/ProcessRunner/Win32 launcher) & REM-E-04 (PreWrite & S1-S4 TOCTOU).
 */
final class CommandAndToctouSecurityTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_e14_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');

        $kp = sodium_crypto_sign_keypair();
        $sk = sodium_crypto_sign_secretkey($kp);
        file_put_contents($tmp . '/.agent-os/.secrets/public/trusted-keys.json', json_encode(['keys' => [[
            'key_id' => 'k-e14', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL',
            'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($kp)), 'status' => 'active',
        ]]]));

        try {
            $res = new PathResolver(projectRootDir: $tmp, programDataBaseDir: $tmp . '/pd');
            $pv = new PathValidator($res);
            $guard = new Win32FsGuard();
            $audit = new JsonlAuditLogWriter($res);
            $nonces = new PersistentNonceStore($res, $guard);
            $verifier = new Gate4Verifier($res, $nonces, $pv, new PinnedEd25519KeyProvider($res), $audit);
            $authority = new AuthorityPolicyValidator($res, $audit);
            $codec = new CanonicalJsonCodec();

            self::testCommandAndRunner($res, $pv, $verifier, $authority, $audit, $codec, $sk, $tmp);
            self::testPreWriteAndToctou($res, $pv, $guard, $verifier, $nonces, $audit, $codec, $sk, $tmp);
            Assert::assertFalse(class_exists(\UniversalAgentOS\Security\Command\CommandBaselineGuard::class), 'CommandBaselineGuard permanently deleted');
        } finally {
            self::rmDir($tmp);
        }
    }
    private static function testCommandAndRunner(
        PathResolver $res, PathValidator $pv, Gate4Verifier $verifier, AuthorityPolicyValidator $authority,
        JsonlAuditLogWriter $audit, CanonicalJsonCodec $codec, string $sk, string $tmp
    ): void {
        $cmdPol = new CommandPolicyValidator($res, $pv, $authority, $verifier, $audit);
        $runner = new ProcessRunner($audit);
        putenv('AGENT_OS_TEST_SECRET_LEAK=top_secret_should_never_leak');
        $_ENV['AGENT_OS_TEST_SECRET_LEAK'] = 'top_secret_should_never_leak';
        $exeInfo = (new ExecutableIntegrityVerifier())->verifyExecutable('php');
        $envClean = ['SystemRoot' => (string)getenv('SystemRoot'), 'PATH' => getenv('SystemRoot') . '\\System32'];
        $vCmd = new ValidatedCommand($exeInfo['path'], $exeInfo['sha256'], [$exeInfo['path'], '-r', 'echo getenv("AGENT_OS_TEST_SECRET_LEAK") === false ? "CLEAN_ENV" : "LEAKED";'], $tmp, false, hash('sha256', 'probe'), 'TEST_ENV_PROBE', $envClean);
        $execRes = $runner->run($vCmd, 5000, 'RUN-E1-ENV');
        putenv('AGENT_OS_TEST_SECRET_LEAK');
        unset($_ENV['AGENT_OS_TEST_SECRET_LEAK']);
        Assert::assertEquals(0, $execRes->exitCode, 'Child probe exited 0 via uaos-proc-launch.exe');
        Assert::assertEquals('CLEAN_ENV', trim($execRes->stdout), 'Child env contains zero leaked parent secrets');

        $timeoutRes = $runner->run(new ValidatedCommand($exeInfo['path'], $exeInfo['sha256'], [$exeInfo['path'], '-r', 'sleep(5);'], $tmp, false, hash('sha256', 'slp'), 'TEST_TIMEOUT', $envClean), 250, 'RUN-E1-TMO');
        Assert::assertTrue($timeoutRes->timedOut && $timeoutRes->exitCode === 124, 'Hung process tree killed deterministically at timeoutMs');

        Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $cmdPol->evaluate('php -v', $tmp, 'A01', 'RUN-E1'), 'Unknown agent A01 denied in CommandPolicy');
        $badShaTok = self::signToken($res, $codec, $sk, 'COMMAND-GIT', 'ORCH-001', 'COMMAND_MUTATE', new JsonObjectMap([
            'executable_canonical_path' => 'git', 'executable_sha256' => str_repeat('0', 64), 'argv' => ['git', 'push'],
            'cwd_canonical' => $tmp, 'cwd_hash' => hash('sha256', $tmp), 'command_hash' => hash('sha256', 'git push'), 'side_effect_summary' => 'test',
        ]));
        Assert::assertThrows(Gate4VerificationException::class, static fn () => $cmdPol->evaluate('git push', $tmp, 'ORCH-001', 'RUN-E1', $badShaTok), 'Wrong executable_sha256 rejected');
    }
    private static function testPreWriteAndToctou(
        PathResolver $res, PathValidator $pv, Win32FsGuard $guard, Gate4Verifier $verifier,
        PersistentNonceStore $nonces, JsonlAuditLogWriter $audit, CanonicalJsonCodec $codec, string $sk, string $tmp
    ): void {
        $gateway = ToolGatewayFactory::build($res, $pv, $verifier, $audit, $nonces, $guard);
        $pw = new PreWriteContentGuard();
        Assert::assertThrows(GovernanceViolationException::class, static fn () => $pw->assertSafeContent('app/a.php', "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"), 'PreWriteContentGuard blocks PEM key');
        Assert::assertThrows(GovernanceViolationException::class, static fn () => $pw->assertSafeContent('app/b.php', '$k = "sk_live_abcdefghijklmnopqrst";'), 'PreWriteContentGuard blocks API secret');
        Assert::assertThrows(GovernanceViolationException::class, static fn () => $pw->assertSafeContent('img/x.png', "\x89PNG<?php system(\$_GET[1]); ?>"), 'PreWriteContentGuard blocks PHP-in-PNG polyglot');

        $gateway->writeFile('src_sample.txt', 'v1', null, null, 'LCOR-001', 'RUN-E4');
        $target = $tmp . DIRECTORY_SEPARATOR . 'src_sample.txt';
        $psDel = '$fs = [System.IO.File]::Open("' . $target . '", "Open", "Read", [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete); [Console]::Out.WriteLine("OPEN"); [Console]::Out.Flush(); [Console]::In.ReadLine() | Out-Null; $fs.Close()';
        $p1 = proc_open(['powershell', '-NoProfile', '-Command', $psDel], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pi1, null, null, ['bypass_shell' => true]);
        fgets($pi1[1]);
        $gateway->writeFile('src_sample.txt', 'v2-shared', null, null, 'LCOR-001', 'RUN-E4');
        fwrite($pi1[0], "OK\n"); fclose($pi1[0]); fclose($pi1[1]); fclose($pi1[2]); proc_close($p1);
        Assert::assertEquals('v2-shared', file_get_contents($target), 'FILE_SHARE_DELETE reader allowed atomic replacement');

        $sensTok = self::signToken($res, $codec, $sk, 'T-TOCTOU', 'LCOR-001', 'FILE_SENSITIVE', new JsonObjectMap(['target_path_rel' => 'app/Http/Kernel.php', 'target_path_hash' => hash('sha256', 'app/Http/Kernel.php'), 'payload_sha256' => hash('sha256', 'v2-blocked'), 'expected_base_file_hash' => hash('sha256', 'v1-init'), 'byte_length' => 10, 'write_mode' => 'REPLACE_EXISTING']));
        $initTok = self::signToken($res, $codec, $sk, 'T-INIT', 'LCOR-001', 'FILE_SENSITIVE', new JsonObjectMap(['target_path_rel' => 'app/Http/Kernel.php', 'target_path_hash' => hash('sha256', 'app/Http/Kernel.php'), 'payload_sha256' => hash('sha256', 'v1-init'), 'expected_base_file_hash' => 'NEW_FILE', 'byte_length' => 7, 'write_mode' => 'CREATE_NEW']));
        $gateway->writeFile('app/Http/Kernel.php', 'v1-init', $initTok, 'T-INIT', 'LCOR-001', 'RUN-E4');
        $sensPath = $tmp . '/app/Http/Kernel.php';
        $psLock = '$fs = [System.IO.File]::Open("' . $sensPath . '", "Open", "Read", [System.IO.FileShare]::Read); [Console]::Out.WriteLine("LOCKED"); [Console]::Out.Flush(); [Console]::In.ReadLine() | Out-Null; $fs.Close()';
        $p2 = proc_open(['powershell', '-NoProfile', '-Command', $psLock], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pi2, null, null, ['bypass_shell' => true]);
        fgets($pi2[1]);
        Assert::assertThrows(ToctouConflictException::class, static fn () => $gateway->writeFile('app/Http/Kernel.php', 'v2-blocked', $sensTok, 'T-TOCTOU', 'LCOR-001', 'RUN-E4'), 'Non-share handle throws ToctouConflictException');
        fwrite($pi2[0], "DONE\n"); fclose($pi2[0]); fclose($pi2[1]); fclose($pi2[2]); proc_close($p2);
        Assert::assertEquals('v1-init', file_get_contents($sensPath), 'Base sensitive target intact after TOCTOU conflict');
        Assert::assertThrows(NonceReplayException::class, static fn () => $gateway->writeFile('app/Http/Kernel.php', 'v2-blocked', $sensTok, 'T-TOCTOU', 'LCOR-001', 'RUN-E4'), 'Consumed S2 nonce cannot replay');

        $rec = (new ToctouCrashReconciler($res, $guard, $audit))->reconcilePendingCommits($nonces->getConnection());
        Assert::assertEquals('MUTATION_ROLLED_BACK_NO_REPLAY', $rec[0]['status'] ?? '', 'S3 fail cleanly reconciled without replay');
        $v2Sha = hash('sha256', 'v2-shared');
        Assert::assertThrows(GovernanceViolationException::class, static fn () => $gateway->moveFile('src_sample.txt', 'moved_sample.txt', null, 'LCOR-001', 'RUN-E4'), 'Untokened move denied');
        $mvTok = self::signToken($res, $codec, $sk, 'RUN-E4', 'LCOR-001', 'FILE_SENSITIVE_MOVE', new JsonObjectMap(['source_path_rel' => 'src_sample.txt', 'source_path_hash' => hash('sha256', 'src_sample.txt'), 'destination_path_rel' => 'moved_sample.txt', 'destination_path_hash' => hash('sha256', 'moved_sample.txt'), 'expected_source_hash' => $v2Sha, 'expected_dest_hash' => 'NEW_FILE', 'overwrite_mode' => 'FAIL_IF_EXISTS']));
        Assert::assertEquals('MOVED', $gateway->moveFile('src_sample.txt', 'moved_sample.txt', $mvTok, 'LCOR-001', 'RUN-E4')['status'], 'TOCTOU MOVE succeeded');
        Assert::assertThrows(GovernanceViolationException::class, static fn () => $gateway->deleteFile('moved_sample.txt', null, 'LCOR-001', 'RUN-E4'), 'Untokened delete denied');
        $delTok = self::signToken($res, $codec, $sk, 'RUN-E4', 'LCOR-001', 'FILE_SENSITIVE_DELETE', new JsonObjectMap(['target_path_rel' => 'moved_sample.txt', 'target_path_hash' => hash('sha256', 'moved_sample.txt'), 'expected_base_file_hash' => $v2Sha, 'delete_reason' => 'cleanup test']));
        Assert::assertEquals('QUARANTINED', $gateway->deleteFile('moved_sample.txt', $delTok, 'LCOR-001', 'RUN-E4')['status'], 'TOCTOU DELETE quarantined target cleanly');
    }

    private static function signToken(PathResolver $res, CanonicalJsonCodec $codec, string $sk, string $task, string $agent, string $op, JsonObjectMap $details): string
    {
        $now = time();
        $c = $codec->encodeObjectMap(['schema_version' => '2.0', 'alg' => 'Ed25519', 'key_id' => 'k-e14', 'audience' => 'uaos-runtime:' . $res->getProjectSha256(), 'environment_fp' => 'win64', 'policy_version' => '4.4', 'run_id' => 'RUN-E4', 'task_id' => $task, 'agent_id' => $agent, 'stage' => 10, 'operation' => $op, 'authorizer_id' => 'human', 'issued_at_utc' => $now, 'expires_at_utc' => $now + 300, 'nonce' => bin2hex(random_bytes(16)), 'operation_details' => $details]);
        return $codec->encodeObjectMap(['payload' => json_decode($c, false), 'signature_b64u' => rtrim(strtr(base64_encode(sodium_crypto_sign_detached("UAOS-GATE4-ED25519-V2\n" . $c, $sk)), '+/', '-_'), '=')]);
    }
    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) { return; }
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
        @rmdir($dir);
    }
}
