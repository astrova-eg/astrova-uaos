<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Security\VerificationKeyProviderInterface;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Verifies Ed25519-signed expiring v2 exceptions in file-size-exceptions.json fail-closed.
 */
final class SizeExceptionVerifier
{
    private const DOMAIN_PREFIX = "UAOS-SIZE-EXCEPTION-V1\n";
    private const REQUIRED_FIELDS = [
        'file_path', 'tier', 'approved_max_lines', 'baseline_sha256',
        'architectural_justification', 'why_split_degrades_cohesion',
        'approver_identity', 'review_expiry_stage', 'review_expiry_utc',
        'external_ed25519_sig', 'key_id',
    ];
    private const AI_PREFIXES = ['ARCH-', 'ORCH-', 'DEV-', 'AI-', 'AGENT-', 'BOT-', 'LCOR-', 'AUD-'];

    /** @var array<string, array<string, array<string, mixed>>> */
    private array $cached = [];

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly VerificationKeyProviderInterface $keyProvider,
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec()
    ) {
    }

    /** @return array{valid: bool, status: string, approved_ceiling: int, reason: string} */
    public function evaluate(string $relPath, string $absPath, int $physicalLines, string $projectRoot): array
    {
        $entries = $this->loadAll($projectRoot);
        $norm = ltrim(str_replace('\\', '/', $relPath), '/');
        if (!isset($entries[$norm])) {
            return ['valid' => false, 'status' => 'NONE', 'approved_ceiling' => 150, 'reason' => 'No file-size exception present.'];
        }
        $ex = $entries[$norm];
        foreach (self::REQUIRED_FIELDS as $field) {
            if (!isset($ex[$field]) || (is_string($ex[$field]) && trim($ex[$field]) === '')) {
                return $this->invalid("Missing required field '{$field}'.");
            }
        }
        $approver = strtoupper((string)$ex['approver_identity']);
        foreach (self::AI_PREFIXES as $prefix) {
            if (str_starts_with($approver, $prefix)) {
                return $this->invalid("AI agent identity '{$approver}' cannot sign size exceptions.");
            }
        }
        $maxLines = (int)$ex['approved_max_lines'];
        $expiryTs = strtotime((string)$ex['review_expiry_utc']);
        if ($expiryTs === false || $expiryTs <= time()) {
            return $this->invalid('Exception review_expiry_utc missing or expired.');
        }
        if ($physicalLines > $maxLines) {
            return $this->invalid("Physical lines ({$physicalLines}) exceed approved ceiling ({$maxLines}).");
        }
        $actualSha = is_file($absPath) ? hash_file('sha256', $absPath) : false;
        if (!is_string($actualSha) || !hash_equals(strtolower((string)$ex['baseline_sha256']), strtolower($actualSha))) {
            return $this->invalid('Exception baseline_sha256 mismatch against disk file.');
        }
        if (!$this->verifySignature($ex)) {
            return $this->invalid('Ed25519 external_ed25519_sig verification failed.');
        }
        return ['valid' => true, 'status' => 'APPROVED', 'approved_ceiling' => $maxLines, 'reason' => 'Human Ed25519 exception verified.'];
    }

    private function verifySignature(array $entry): bool
    {
        try {
            $b64 = strtr((string)$entry['external_ed25519_sig'], '-_', '+/');
            $pad = strlen($b64) % 4;
            if ($pad > 0) {
                $b64 .= str_repeat('=', 4 - $pad);
            }
            $sig = base64_decode($b64, true);
            if (!is_string($sig) || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES) {
                return false;
            }
            $key = $this->keyProvider->getPublicKey((string)$entry['key_id']);
            if ($key->isRevoked() || !in_array($key->purpose, ['GOVERNANCE', 'HUMAN_CHECKPOINT', 'GATE4_APPROVAL'], true)) {
                return false;
            }
            $pk = $key->publicKeyRawBytes;
            if (strlen($pk) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                return false;
            }
            $payload = $entry;
            unset($payload['external_ed25519_sig'], $payload['key_id']);
            $msg = self::DOMAIN_PREFIX . $this->codec->encodeObjectMap($payload);
            return sodium_crypto_sign_verify_detached($sig, $msg, $pk);
        } catch (\Throwable) {
            return false;
        }
    }

    /** @return array<string, array<string, mixed>> */
    private function loadAll(string $projectRoot): array
    {
        $candidates = [
            $this->pathResolver->getPackageResourcesDir() . '/governance/file-size-exceptions.json',
            rtrim($projectRoot, '/\\') . '/.agent-os/governance/file-size-exceptions.json',
        ];
        clearstatcache();
        $cacheKey = $projectRoot . '|' . implode(',', array_map(static fn (string $p): string => is_file($p) ? (string)filemtime($p) . ':' . (string)filesize($p) : 'missing', $candidates));
        if (isset($this->cached[$cacheKey])) {
            return $this->cached[$cacheKey];
        }
        $out = [];
        foreach ($candidates as $path) {
            if (!is_file($path)) {
                continue;
            }
            $data = json_decode((string)file_get_contents($path), true);
            foreach ((array)($data['exceptions'] ?? []) as $ex) {
                if (is_array($ex) && !empty($ex['file_path'])) {
                    $k = ltrim(str_replace('\\', '/', (string)$ex['file_path']), '/');
                    $out[$k] = $ex;
                }
            }
        }
        return $this->cached[$cacheKey] = $out;
    }

    /** @return array{valid: bool, status: string, approved_ceiling: int, reason: string} */
    private function invalid(string $reason): array
    {
        return ['valid' => false, 'status' => 'INVALID_OR_EXPIRED_SIZE_EXCEPTION', 'approved_ceiling' => 150, 'reason' => $reason];
    }
}
