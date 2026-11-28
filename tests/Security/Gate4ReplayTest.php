<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Security;

use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\Exceptions\NonceReplayException;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Tests\Assert;

class Gate4ReplayTest
{
    public static function run(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_g4_replay_' . bin2hex(random_bytes(4));
        mkdir($tmpDir . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmpDir . '/.agent-os/state', 0755, true);
        file_put_contents($tmpDir . '/composer.json', '{}');

        try {
            $kp = sodium_crypto_sign_keypair();
            $pub = sodium_crypto_sign_publickey($kp);
            $priv = sodium_crypto_sign_secretkey($kp);
            file_put_contents($tmpDir . '/.agent-os/.secrets/public/trusted-keys.json', json_encode([
                'keys' => [[
                    'key_id' => 'ed25519-replay-1',
                    'alg' => 'Ed25519',
                    'purpose' => 'GATE4_APPROVAL',
                    'public_key_b64' => base64_encode($pub),
                    'status' => 'active',
                ]],
            ]));

            $resolver = new PathResolver(projectRootDir: $tmpDir, programDataBaseDir: $tmpDir . '/programdata');
            $validator = new PathValidator($resolver);
            $nonceStore = new PersistentNonceStore($resolver);
            $codec = new CanonicalJsonCodec();
            $auditWriter = new \UniversalAgentOS\Audit\JsonlAuditLogWriter($resolver);
            $verifier = new Gate4Verifier($resolver, $nonceStore, $validator, new PinnedEd25519KeyProvider($resolver), $auditWriter, $codec);

            $now = time();
            $payload = [
                'schema_version' => '2.0',
                'alg' => 'Ed25519',
                'key_id' => 'ed25519-replay-1',
                'audience' => 'uaos-runtime:' . $resolver->getProjectSha256(),
                'environment_fp' => 'win64-dev',
                'policy_version' => '4.4',
                'run_id' => 'RUN-REPLAY',
                'task_id' => 'TASK-REPLAY-001',
                'agent_id' => 'ORCH-001',
                'stage' => 10,
                'operation' => 'STAGE_ADVANCE',
                'authorizer_id' => 'reviewer',
                'issued_at_utc' => $now,
                'expires_at_utc' => $now + 600,
                'nonce' => bin2hex(random_bytes(16)),
                'operation_details' => new JsonObjectMap([
                    'from_stage' => 9,
                    'to_stage' => 10,
                    'prerequisite_cert_hashes' => new JsonObjectMap([]),
                    'spec_or_plan_sha256' => hash('sha256', 'spec'),
                ]),
            ];
            $canonical = $codec->encodeObjectMap($payload);
            $sig = sodium_crypto_sign_detached("UAOS-GATE4-ED25519-V2\n" . $canonical, $priv);
            $signedToken = $codec->encodeObjectMap([
                'payload' => json_decode($canonical, false),
                'signature_b64u' => rtrim(strtr(base64_encode($sig), '+/', '-_'), '='),
            ]);

            $request = new Gate4Request(basename($tmpDir), $tmpDir, 'TASK-REPLAY-001', 10, 10, 'STAGE_ADVANCE');
            $resp1 = $verifier->verifyToken($signedToken, $request);
            Assert::assertTrue($resp1->cleared, 'Initial Ed25519 Gate 4 clearance succeeded');

            Assert::assertThrows(NonceReplayException::class, function () use ($verifier, $signedToken, $request) {
                $verifier->verifyToken($signedToken, $request);
            }, 'Replaying consumed Ed25519 Gate 4 token throws NonceReplayException');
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
