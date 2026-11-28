<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Keys;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Security\VerificationKeyProviderInterface;
use UniversalAgentOS\DTO\TrustedEd25519Key;
use UniversalAgentOS\Exceptions\KeyConfigurationException;
use UniversalAgentOS\Security\Canonical\PlatformGuard;

/**
 * Loads pinned read-only Ed25519 verification public keys from .agent-os/.secrets/public/trusted-keys.json.
 */
final class PinnedEd25519KeyProvider implements VerificationKeyProviderInterface
{
    private const FORBIDDEN_SECRET_FIELDS = ['private_key', 'private_key_b64', 'secret', 'secret_b64', 'hmac', 'sk'];
    private const ALLOWED_PURPOSES = ['GATE4_APPROVAL', 'AUDIT_ANCHOR', 'HUMAN_CHECKPOINT', 'GOVERNANCE'];

    private string $trustedKeysPath;
    /** @var array<string, TrustedEd25519Key>|null */
    private ?array $cached = null;

    public function __construct(PathResolverInterface $pathResolver, ?string $overridePath = null)
    {
        PlatformGuard::assert64BitAndExtensions();
        $this->trustedKeysPath = $overridePath
            ?? ($pathResolver->getProjectPublicSecretsDir() . DIRECTORY_SEPARATOR . 'trusted-keys.json');
    }

    public function getPublicKey(string $keyId): TrustedEd25519Key
    {
        $keys = $this->listTrustedKeys();
        if (!isset($keys[$keyId])) {
            throw new KeyConfigurationException(
                "Trusted Ed25519 public key '{$keyId}' not found.",
                KeyConfigurationException::CODE_KEY_NOT_FOUND
            );
        }
        return $keys[$keyId];
    }

    public function getActivePublicKey(string $keyId): TrustedEd25519Key
    {
        $key = $this->getPublicKey($keyId);
        if (!$key->isActive()) {
            throw new KeyConfigurationException(
                "Trusted key '{$keyId}' has status '{$key->status}' and cannot authorize new tokens.",
                KeyConfigurationException::CODE_KEY_REVOKED
            );
        }
        return $key;
    }

    public function isKeyUsableAt(string $keyId, int $anchoredEpochUtc): bool
    {
        $key = $this->getPublicKey($keyId);
        if ($key->validFromUtc !== null && $anchoredEpochUtc < $key->validFromUtc) {
            return false;
        }
        if ($key->isActive()) {
            return true;
        }
        if ($key->isRevoked() && $key->revokedAtUtc !== null && $anchoredEpochUtc > 0) {
            return $anchoredEpochUtc < $key->revokedAtUtc;
        }
        return false;
    }

    public function listTrustedKeys(): array
    {
        if ($this->cached !== null) {
            return $this->cached;
        }
        if (!is_file($this->trustedKeysPath)) {
            throw new KeyConfigurationException(
                "Missing pinned public key file: {$this->trustedKeysPath}",
                KeyConfigurationException::CODE_KEY_NOT_FOUND
            );
        }
        $raw = file_get_contents($this->trustedKeysPath);
        $decoded = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($decoded) || !isset($decoded['keys']) || !is_array($decoded['keys'])) {
            throw new KeyConfigurationException('Malformed trusted-keys.json payload.');
        }

        $parsed = [];
        foreach ($decoded['keys'] as $entry) {
            if (!is_array($entry)) {
                throw new KeyConfigurationException('Malformed key entry inside trusted-keys.json.');
            }
            $dto = $this->parseEntry($entry);
            $parsed[$dto->keyId] = $dto;
        }
        $this->cached = $parsed;
        return $parsed;
    }

    /**
     * @param array<string, mixed> $entry
     */
    private function parseEntry(array $entry): TrustedEd25519Key
    {
        foreach (self::FORBIDDEN_SECRET_FIELDS as $forbidden) {
            if (array_key_exists($forbidden, $entry)) {
                throw new KeyConfigurationException(
                    "Forbidden private/symmetric key material '{$forbidden}' detected in trusted-keys.json.",
                    KeyConfigurationException::CODE_INVALID_PURPOSE
                );
            }
        }
        $keyId = (string)($entry['key_id'] ?? '');
        $alg = (string)($entry['alg'] ?? '');
        $purpose = (string)($entry['purpose'] ?? '');
        $status = (string)($entry['status'] ?? '');
        if ($keyId === '' || $alg !== 'Ed25519') {
            throw new KeyConfigurationException("Trusted key '{$keyId}' must specify alg=Ed25519.");
        }
        if ($purpose === 'M2M_INTEGRITY' || !in_array($purpose, self::ALLOWED_PURPOSES, true)) {
            throw new KeyConfigurationException("Trusted key '{$keyId}' has invalid purpose '{$purpose}'.", KeyConfigurationException::CODE_INVALID_PURPOSE);
        }
        if (!in_array($status, ['active', 'revoked'], true)) {
            throw new KeyConfigurationException("Trusted key '{$keyId}' has invalid status '{$status}'.");
        }
        return new TrustedEd25519Key(
            keyId: $keyId,
            algorithm: $alg,
            purpose: $purpose,
            publicKeyRawBytes: $this->decodePublicKeyBytes($entry, $keyId),
            status: $status,
            validFromUtc: isset($entry['valid_from_utc']) ? (int)$entry['valid_from_utc'] : null,
            revokedAtUtc: isset($entry['revoked_at_utc']) ? (int)$entry['revoked_at_utc'] : null
        );
    }

    /** @param array<string, mixed> $entry */
    private function decodePublicKeyBytes(array $entry, string $keyId): string
    {
        $raw = isset($entry['public_key_b64']) && is_string($entry['public_key_b64'])
            ? base64_decode($entry['public_key_b64'], true)
            : (isset($entry['public_key_hex']) && is_string($entry['public_key_hex']) ? @hex2bin($entry['public_key_hex']) : null);
        if (!is_string($raw) || strlen($raw) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new KeyConfigurationException("Public key '{$keyId}' must decode to 32 Ed25519 bytes.");
        }
        return $raw;
    }
}
