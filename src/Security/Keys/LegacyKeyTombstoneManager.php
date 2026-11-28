<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Keys;

use UniversalAgentOS\Contracts\PathResolverInterface;

/**
 * Detects and records non-secret SHA-256 tombstones for legacy symmetric gate4-*.key files.
 */
final class LegacyKeyTombstoneManager
{
    public function __construct(private readonly PathResolverInterface $pathResolver)
    {
    }

    /**
     * @return array<int, string>
     */
    public function detectActiveLegacyKeys(): array
    {
        $secretsDir = $this->pathResolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . '.secrets';
        if (!is_dir($secretsDir)) {
            return [];
        }
        $matches = glob($secretsDir . DIRECTORY_SEPARATOR . '*.key') ?: [];
        sort($matches);
        return $matches;
    }

    /**
     * Computes tombstone metadata and securely removes legacy symmetric key file.
     *
     * @return array<int, array<string, mixed>>
     */
    public function retireLegacyKeys(): array
    {
        $files = $this->detectActiveLegacyKeys();
        if ($files === []) {
            return [];
        }
        $recoveryDir = $this->pathResolver->getProjectAuditRecoveryDir();
        if (!is_dir($recoveryDir)) {
            mkdir($recoveryDir, 0755, true);
        }
        $tombstones = [];
        foreach ($files as $file) {
            $bytes = file_get_contents($file);
            $sha256 = hash('sha256', is_string($bytes) ? $bytes : '');
            $tombstones[] = [
                'legacy_key_file' => basename($file),
                'sha256_fingerprint' => $sha256,
                'retired_utc' => gmdate('Y-m-d\TH:i:s\Z'),
            ];
            $len = is_string($bytes) ? strlen($bytes) : 0;
            if ($len > 0) {
                file_put_contents($file, str_repeat("\0", $len));
            }
            @unlink($file);
        }

        $logPath = $recoveryDir . DIRECTORY_SEPARATOR . 'retired-keys.json';
        $existing = is_file($logPath) ? (json_decode((string)file_get_contents($logPath), true) ?: []) : [];
        $merged = array_merge(is_array($existing) ? $existing : [], $tombstones);
        file_put_contents($logPath, json_encode($merged, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

        return $tombstones;
    }
}
