<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use stdClass;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Security\Canonical\CanonicalControlGuard;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Validates the 16 canonical common fields and time bounds of a UAOS-GATE4-ED25519-V2 token.
 */
final class Gate4PayloadValidator
{
    public const DOMAIN_PREFIX = "UAOS-GATE4-ED25519-V2\n";
    private const ALLOWED_OPERATIONS = [
        'FILE_SENSITIVE',
        'FILE_SENSITIVE_DELETE',
        'FILE_SENSITIVE_MOVE',
        'COMMAND_MUTATE',
        'STAGE_ADVANCE',
    ];
    private const COMMON_FIELDS = [
        'schema_version', 'alg', 'key_id', 'audience', 'environment_fp', 'policy_version',
        'run_id', 'task_id', 'agent_id', 'stage', 'operation', 'authorizer_id',
        'issued_at_utc', 'expires_at_utc', 'nonce', 'operation_details',
    ];

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec()
    ) {
    }

    /**
     * @return array{payload: stdClass, signature: string, canonical_bytes: string}
     */
    public function decodeAndValidateEnvelope(string $rawTokenJson, ?int $nowUtc = null): array
    {
        $envelope = $this->codec->decode($rawTokenJson);
        if (!$envelope instanceof stdClass) {
            throw new Gate4VerificationException('Gate 4 token envelope must be a JSON object.');
        }
        $envVars = get_object_vars($envelope);
        if (array_diff(array_keys($envVars), ['payload', 'signature_b64u']) !== [] || !isset($envVars['payload'], $envVars['signature_b64u'])) {
            throw new Gate4VerificationException('Gate 4 envelope must contain strictly payload and signature_b64u.');
        }
        if (!$envVars['payload'] instanceof stdClass || !is_string($envVars['signature_b64u'])) {
            throw new Gate4VerificationException('Invalid payload or signature_b64u inside Gate 4 envelope.');
        }
        $sigBytes = $this->decodeBase64Url($envVars['signature_b64u']);
        if (strlen($sigBytes) !== SODIUM_CRYPTO_SIGN_BYTES) {
            throw new Gate4VerificationException('Gate 4 Ed25519 signature must decode to exactly 64 bytes.');
        }

        $payload = $envVars['payload'];
        $this->assertCommonFields($payload, $nowUtc ?? time());
        $canonicalBytes = $this->codec->encode($payload);

        return ['payload' => $payload, 'signature' => $sigBytes, 'canonical_bytes' => $canonicalBytes];
    }

    private function assertCommonFields(stdClass $payload, int $now): void
    {
        $vars = get_object_vars($payload);
        $missing = array_diff(self::COMMON_FIELDS, array_keys($vars));
        $extra = array_diff(array_keys($vars), self::COMMON_FIELDS);
        if ($missing !== [] || $extra !== []) {
            throw new Gate4VerificationException('Gate 4 payload must contain the exact 16 common fields.');
        }
        if ($vars['schema_version'] !== '2.0' || $vars['alg'] !== 'Ed25519') {
            throw new Gate4VerificationException('Unsupported Gate 4 schema_version or alg.');
        }
        foreach (['key_id', 'environment_fp', 'policy_version', 'run_id', 'task_id', 'agent_id'] as $asciiField) {
            if (!is_string($vars[$asciiField])) {
                throw new Gate4VerificationException("Field '{$asciiField}' must be a string.");
            }
            CanonicalControlGuard::assertPrintableAscii($vars[$asciiField], $asciiField);
        }
        if (!is_string($vars['authorizer_id']) || $vars['authorizer_id'] === '') {
            throw new Gate4VerificationException('authorizer_id must be a non-empty string.');
        }
        CanonicalControlGuard::assertCleanText($vars['authorizer_id'], 'authorizer_id');

        $expectedAudience = 'uaos-runtime:' . $this->pathResolver->getProjectSha256();
        if (!is_string($vars['audience']) || !hash_equals($expectedAudience, $vars['audience'])) {
            throw new Gate4VerificationException('Gate 4 audience project_sha256 mismatch.');
        }
        if (!is_int($vars['stage']) || !is_int($vars['issued_at_utc']) || !is_int($vars['expires_at_utc'])) {
            throw new Gate4VerificationException('stage, issued_at_utc, and expires_at_utc must be integers.');
        }
        if (!is_string($vars['operation']) || !in_array($vars['operation'], self::ALLOWED_OPERATIONS, true)) {
            throw new Gate4VerificationException('Unsupported Gate 4 operation type.');
        }
        if (!is_string($vars['nonce']) || preg_match('/^[0-9a-f]{32,128}$/', $vars['nonce']) !== 1) {
            throw new Gate4VerificationException('Gate 4 nonce must be >= 128-bit lowercase hex.');
        }
        $this->assertTimeWindow($vars['issued_at_utc'], $vars['expires_at_utc'], $vars['operation'], $now);
        if (!$vars['operation_details'] instanceof stdClass) {
            throw new Gate4VerificationException('operation_details must be a JSON object.');
        }
    }

    private function assertTimeWindow(int $issuedAt, int $expiresAt, string $operation, int $now): void
    {
        if ($issuedAt > $now + 60) {
            throw new Gate4VerificationException('Gate 4 issued_at_utc exceeds +60s clock skew bound.');
        }
        if ($now > $expiresAt) {
            throw new Gate4VerificationException("Gate 4 token expired at {$expiresAt} (current: {$now}).");
        }
        $ttl = $expiresAt - $issuedAt;
        $maxTtl = $operation === 'STAGE_ADVANCE' ? 3600 : 900;
        if ($ttl <= 0 || $ttl > $maxTtl) {
            throw new Gate4VerificationException("Gate 4 token TTL {$ttl}s violates max {$maxTtl}s for {$operation}.");
        }
    }

    private function decodeBase64Url(string $b64u): string
    {
        if ($b64u === '' || preg_match('/^[A-Za-z0-9\-_]+={0,2}$/', $b64u) !== 1) {
            throw new Gate4VerificationException('Invalid base64url signature encoding.');
        }
        $b64 = strtr($b64u, '-_', '+/');
        $pad = strlen($b64) % 4;
        if ($pad > 0) {
            $b64 .= str_repeat('=', 4 - $pad);
        }
        $decoded = base64_decode($b64, true);
        if (!is_string($decoded)) {
            throw new Gate4VerificationException('Failed decoding base64url signature.');
        }
        return $decoded;
    }
}
