<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Security;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\Exceptions\AgentOSException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Security\Command\ExecutableIntegrityVerifier;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Tests\Assert;

class GitCommandAuthorizationTest
{
    public static function run(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_git_auth_' . bin2hex(random_bytes(4));
        mkdir($tmpDir . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmpDir . '/.agent-os/state', 0755, true);
        mkdir($tmpDir . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmpDir . '/composer.json', '{"name":"uaos/test","description":"test","license":"MIT"}');
        file_put_contents($tmpDir . '/valid.php', "<?php\ndeclare(strict_types=1);\n");

        try {
            $kp = sodium_crypto_sign_keypair();
            $pub = sodium_crypto_sign_publickey($kp);
            $priv = sodium_crypto_sign_secretkey($kp);
            file_put_contents($tmpDir . '/.agent-os/.secrets/public/trusted-keys.json', json_encode(['keys' => [[
                'key_id' => 'ed25519-cmd-1', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL',
                'public_key_b64' => base64_encode($pub), 'status' => 'active',
            ]]]));

            $resolver = new PathResolver(projectRootDir: $tmpDir, programDataBaseDir: $tmpDir . '/programdata');
            $validator = new PathValidator($resolver);
            $nonceStore = new PersistentNonceStore($resolver);
            $codec = new CanonicalJsonCodec();
            $auditWriter = new JsonlAuditLogWriter($resolver);
            $verifier = new Gate4Verifier($resolver, $nonceStore, $validator, new PinnedEd25519KeyProvider($resolver), $auditWriter, $codec);
            $gateway = ToolGatewayFactory::build($resolver, $validator, $verifier, $auditWriter, $nonceStore);
            $gitBin = (new ExecutableIntegrityVerifier())->verifyExecutable('git');

            $issueCmdToken = static function (string $exePath, string $exeSha, string $cmdStr) use ($codec, $resolver, $priv, $tmpDir): string {
                $now = time();
                $payload = [
                    'schema_version' => '2.0', 'alg' => 'Ed25519', 'key_id' => 'ed25519-cmd-1',
                    'audience' => 'uaos-runtime:' . $resolver->getProjectSha256(), 'environment_fp' => 'win64-dev',
                    'policy_version' => '4.4', 'run_id' => 'RUN-CMD', 'task_id' => 'COMMAND-GIT',
                    'agent_id' => 'ORCH-001', 'stage' => 10, 'operation' => 'COMMAND_MUTATE',
                    'authorizer_id' => 'security-admin', 'issued_at_utc' => $now, 'expires_at_utc' => $now + 300,
                    'nonce' => bin2hex(random_bytes(16)),
                    'operation_details' => new JsonObjectMap([
                        'executable_canonical_path' => $exePath, 'executable_sha256' => $exeSha,
                        'argv' => explode(' ', $cmdStr), 'cwd_canonical' => $tmpDir,
                        'cwd_hash' => hash('sha256', $tmpDir), 'command_hash' => hash('sha256', $cmdStr),
                        'side_effect_summary' => 'Authorized test mutation command',
                    ]),
                ];
                $c = $codec->encodeObjectMap($payload);
                $sig = sodium_crypto_sign_detached("UAOS-GATE4-ED25519-V2\n" . $c, $priv);
                return $codec->encodeObjectMap(['payload' => json_decode($c, false), 'signature_b64u' => rtrim(strtr(base64_encode($sig), '+/', '-_'), '=')]);
            };

            Assert::assertThrows(GovernanceViolationException::class, fn () => $gateway->executeShell('git push origin main', null, null, 'ORCH-001', 'RUN-CMD'), 'git push without auth blocked');
            Assert::assertThrows(AgentOSException::class, fn () => $gateway->executeShell('git push origin main', null, '{"tampered":"token"}', 'ORCH-001', 'RUN-CMD'), 'git push with invalid token blocked');

            $validToken = $issueCmdToken($gitBin['path'], $gitBin['sha256'], 'git push --dry-run');
            $pushResult = $gateway->executeShell('git push --dry-run', null, $validToken, 'ORCH-001', 'RUN-CMD');
            Assert::assertEquals('git push --dry-run', $pushResult['command'], 'Gate 4 cleared non-destructive git push executed');

            foreach (['git push origin main --force', 'git push origin main --force-with-lease', 'git push origin --delete feature', 'git push origin +refs/heads/main', 'git push origin :remote-branch', 'git reset --hard HEAD~1', 'git clean -fd', 'git branch -D kill'] as $bad) {
                Assert::assertTrue($gateway->isDangerousCommand($bad), "Blocked destructive git command: {$bad}");
                Assert::assertThrows(GovernanceViolationException::class, fn () => $gateway->executeShell($bad, null, null, 'ORCH-001', 'RUN-CMD'), "Rejected execution: {$bad}");
            }

            $repoResolver = new PathResolver();
            $repoGateway = ToolGatewayFactory::build($repoResolver, new PathValidator($repoResolver), $verifier, $auditWriter, $nonceStore);
            $statusRes = $repoGateway->executeShell('git status --short', null, null, 'ORCH-001', 'RUN-CMD');
            Assert::assertEquals(0, $statusRes['exit_code'], 'Allowlisted git status succeeds');
            $lintRes = $repoGateway->executeShell('php -l src/Runtime/PathResolver.php', null, null, 'ORCH-001', 'RUN-CMD');
            Assert::assertEquals(0, $lintRes['exit_code'], 'Allowlisted php -l succeeds');

            $tokens = $gateway->tokenizeCommand('git commit -m "feat: initial" --author="Test <t@e.com>"');
            Assert::assertEquals(5, count($tokens), 'Tokenizer preserved 5 tokens');
        } finally {
            self::rmDir($tmpDir);
        }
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
