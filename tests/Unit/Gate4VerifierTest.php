<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit;

use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Exceptions\KeyConfigurationException;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Tests\Assert;

class Gate4VerifierTest
{
    public static function run(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_g4_test_' . bin2hex(random_bytes(4));
        mkdir($tmpDir . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmpDir . '/.agent-os/state', 0755, true);
        file_put_contents($tmpDir . '/composer.json', '{}');

        try {
            $kp = sodium_crypto_sign_keypair();
            $pub = sodium_crypto_sign_publickey($kp);
            $priv = sodium_crypto_sign_secretkey($kp);

            $kpRevoked = sodium_crypto_sign_keypair();
            $pubRevoked = sodium_crypto_sign_publickey($kpRevoked);
            $privRevoked = sodium_crypto_sign_secretkey($kpRevoked);

            $keysJson = [
                'keys' => [
                    [
                        'key_id' => 'ed25519-test-1',
                        'alg' => 'Ed25519',
                        'purpose' => 'GATE4_APPROVAL',
                        'public_key_b64' => base64_encode($pub),
                        'status' => 'active',
                    ],
                    [
                        'key_id' => 'ed25519-revoked-1',
                        'alg' => 'Ed25519',
                        'purpose' => 'GATE4_APPROVAL',
                        'public_key_b64' => base64_encode($pubRevoked),
                        'status' => 'revoked',
                        'revoked_at_utc' => time() - 60,
                    ],
                ],
            ];
            file_put_contents($tmpDir . '/.agent-os/.secrets/public/trusted-keys.json', json_encode($keysJson));

            $resolver = new PathResolver(projectRootDir: $tmpDir, programDataBaseDir: $tmpDir . '/programdata');
            $validator = new PathValidator($resolver);
            $nonceStore = new PersistentNonceStore($resolver);
            $keyProvider = new PinnedEd25519KeyProvider($resolver);
            $codec = new CanonicalJsonCodec();
            $auditWriter = new \UniversalAgentOS\Audit\JsonlAuditLogWriter($resolver);
            $verifier = new Gate4Verifier($resolver, $nonceStore, $validator, $keyProvider, $auditWriter, $codec);

            $audience = 'uaos-runtime:' . $resolver->getProjectSha256();
            $taskId = 'TASK-G4-TEST-001';
            $now = time();
            $makeToken = static function (array $overrides, string $privKey, string $keyId = 'ed25519-test-1') use ($codec, $audience, $taskId, $now): string {
                $payload = array_merge([
                    'schema_version' => '2.0',
                    'alg' => 'Ed25519',
                    'key_id' => $keyId,
                    'audience' => $audience,
                    'environment_fp' => 'win64-dev',
                    'policy_version' => '4.4',
                    'run_id' => 'RUN-001',
                    'task_id' => $taskId,
                    'agent_id' => 'ORCH-001',
                    'stage' => 10,
                    'operation' => 'STAGE_ADVANCE',
                    'authorizer_id' => 'human-reviewer',
                    'issued_at_utc' => $now,
                    'expires_at_utc' => $now + 600,
                    'nonce' => bin2hex(random_bytes(16)),
                    'operation_details' => new JsonObjectMap([
                        'from_stage' => 9,
                        'to_stage' => 10,
                        'prerequisite_cert_hashes' => new JsonObjectMap(['gate0_hash' => hash('sha256', 'g0')]),
                        'spec_or_plan_sha256' => hash('sha256', 'spec'),
                    ]),
                ], $overrides);
                $canonical = $codec->encodeObjectMap($payload);
                $sig = sodium_crypto_sign_detached("UAOS-GATE4-ED25519-V2\n" . $canonical, $privKey);
                return $codec->encodeObjectMap([
                    'payload' => json_decode($canonical, false),
                    'signature_b64u' => rtrim(strtr(base64_encode($sig), '+/', '-_'), '='),
                ]);
            };

            $request = new Gate4Request(
                projectId: basename($resolver->getProjectRootDir()),
                projectRoot: $resolver->getProjectRootDir(),
                taskId: $taskId,
                stage: 10,
                clearedStage: 10,
                operation: 'STAGE_ADVANCE'
            );

            // 1. Valid Ed25519 token succeeds
            $signedToken = $makeToken([], $priv);
            $response = $verifier->verifyToken($signedToken, $request);
            Assert::assertTrue($response->cleared, 'Valid Ed25519 Gate 4 token clearance granted');
            Assert::assertEquals('human-reviewer', $response->authorizer, 'Authorizer identity preserved');

            // 2. Tampered signature fails
            $tampered = str_replace('human-reviewer', 'malicious-user', $signedToken);
            Assert::assertThrows(Gate4VerificationException::class, fn () => $verifier->verifyToken($tampered, $request), 'Tampered Ed25519 token rejected');

            // 3. Revoked key fails
            $revokedKeyToken = $makeToken(['key_id' => 'ed25519-revoked-1'], $privRevoked, 'ed25519-revoked-1');
            Assert::assertThrows(KeyConfigurationException::class, fn () => $verifier->verifyToken($revokedKeyToken, $request), 'Revoked Ed25519 key rejected');

            // 4. Wrong audience project_sha256 fails
            $wrongAud = $makeToken(['audience' => 'uaos-runtime:' . str_repeat('0', 64)], $priv);
            Assert::assertThrows(Gate4VerificationException::class, fn () => $verifier->verifyToken($wrongAud, $request), 'Wrong project_sha256 audience rejected');

            // 5. Wrong task_id fails
            $wrongTask = $makeToken(['task_id' => 'OTHER-TASK'], $priv);
            Assert::assertThrows(Gate4VerificationException::class, fn () => $verifier->verifyToken($wrongTask, $request), 'Task ID mismatch rejected');

            // 6. Expired token fails
            $expired = $makeToken(['issued_at_utc' => $now - 600, 'expires_at_utc' => $now - 10], $priv);
            Assert::assertThrows(Gate4VerificationException::class, fn () => $verifier->verifyToken($expired, $request), 'Expired Ed25519 token rejected');

            // 7. Revoked nonce fails
            $revNonce = bin2hex(random_bytes(16));
            $revNonceTok = $makeToken(['nonce' => $revNonce], $priv);
            file_put_contents($resolver->getProjectStateDir() . '/revocations.json', json_encode([$revNonce]));
            Assert::assertThrows(Gate4VerificationException::class, fn () => $verifier->verifyToken($revNonceTok, $request), 'Revoked nonce rejected');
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
