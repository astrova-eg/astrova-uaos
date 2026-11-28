<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

use UniversalAgentOS\Contracts\Security\VerificationKeyProviderInterface;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Classifies repository/host files across 4 governance tiers with signed Tier C baseline immunity.
 */
final class GovernanceTierClassifier
{
    private const TIER_D_PREFIXES = ['vendor/', 'node_modules/', '.git/', 'storage/', 'bootstrap/cache/', '.agent-os/audit/', '.agent-os/state/'];
    private const TIER_A_PREFIXES = ['src/', 'bin/', 'tests/', 'verification/', 'scripts/', 'templates/'];
    private const TIER_B_PREFIXES = ['app/', 'bootstrap/', 'config/', 'database/', 'routes/', 'resources/'];
    private const EXECUTABLE_EXTS = ['php', 'js', 'ts', 'ps1', 'sh'];

    /** @var array<string, array{valid: bool, error: ?string, files: array<string, string>}> */
    private array $baselineCache = [];

    public function __construct(
        private readonly VerificationKeyProviderInterface $keyProvider,
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec()
    ) {
    }

    /** @return array{tier: string, category: string, exempt: bool, baseline_error: ?string} */
    public function classify(string $relPath, string $absPath, string $projectRoot): array
    {
        $norm = ltrim(str_replace('\\', '/', $relPath), '/');
        foreach (self::TIER_D_PREFIXES as $prefix) {
            if (str_starts_with($norm, $prefix)) {
                return ['tier' => 'Tier D', 'category' => 'excluded_vendor_or_runtime', 'exempt' => true, 'baseline_error' => null];
            }
        }
        if (str_ends_with(strtolower($norm), '.md') || str_ends_with(strtolower($norm), '.lock')) {
            return ['tier' => 'Tier D', 'category' => 'documentation_or_lockfile', 'exempt' => true, 'baseline_error' => null];
        }

        $baseline = $this->loadVerifiedBaseline($projectRoot);
        if ($baseline['valid'] && isset($baseline['files'][$norm])) {
            $sha = is_file($absPath) ? hash_file('sha256', $absPath) : '';
            if (is_string($sha) && hash_equals(strtolower($baseline['files'][$norm]), strtolower($sha))) {
                return ['tier' => 'Tier C', 'category' => 'signed_host_baseline', 'exempt' => true, 'baseline_error' => null];
            }
            return ['tier' => 'Tier B', 'category' => 'modified_baseline_executable', 'exempt' => false, 'baseline_error' => null];
        }

        if ($this->startsWithAny($norm, self::TIER_A_PREFIXES) && $this->isExecutable($norm)) {
            return ['tier' => 'Tier A', 'category' => 'uaos_executable', 'exempt' => false, 'baseline_error' => $baseline['error']];
        }
        if ($this->startsWithAny($norm, self::TIER_B_PREFIXES) && ($this->isExecutable($norm) || str_ends_with(strtolower($norm), '.blade.php'))) {
            $cat = str_ends_with(strtolower($norm), '.blade.php') ? 'host_blade_executable' : 'host_executable';
            return ['tier' => 'Tier B', 'category' => $cat, 'exempt' => false, 'baseline_error' => $baseline['error']];
        }
        if ($norm === 'composer.json' || $norm === 'package.json') {
            return ['tier' => 'Tier D', 'category' => 'project_manifest', 'exempt' => true, 'baseline_error' => $baseline['error']];
        }
        return ['tier' => 'Tier D', 'category' => 'non_executable_asset', 'exempt' => true, 'baseline_error' => $baseline['error']];
    }

    /** @return array{valid: bool, error: ?string, files: array<string, string>} */
    public function loadVerifiedBaseline(string $projectRoot): array
    {
        $manifestPath = rtrim($projectRoot, '/\\') . '/.agent-os/governance/host-baseline-manifest.json';
        clearstatcache(true, $manifestPath);
        $cacheKey = $manifestPath . '|' . (is_file($manifestPath) ? (string)filemtime($manifestPath) . ':' . (string)filesize($manifestPath) : 'missing');
        if (isset($this->baselineCache[$cacheKey])) {
            return $this->baselineCache[$cacheKey];
        }
        if (!is_file($manifestPath)) {
            return $this->baselineCache[$cacheKey] = ['valid' => false, 'error' => null, 'files' => []];
        }
        $data = json_decode((string)file_get_contents($manifestPath), true);
        if (!is_array($data) || !isset($data['files']) || !is_array($data['files']) || empty($data['signature_b64u']) || empty($data['key_id'])) {
            return $this->baselineCache[$cacheKey] = ['valid' => false, 'error' => 'HOST_BASELINE_SIGNATURE_INVALID: Malformed manifest.', 'files' => []];
        }
        try {
            $b64 = strtr((string)$data['signature_b64u'], '-_', '+/');
            if (($pad = strlen($b64) % 4) > 0) {
                $b64 .= str_repeat('=', 4 - $pad);
            }
            $sig = base64_decode($b64, true);
            $key = $this->keyProvider->getPublicKey((string)$data['key_id']);
            if ($key->isRevoked() || !in_array($key->purpose, ['GOVERNANCE', 'HUMAN_CHECKPOINT', 'GATE4_APPROVAL'], true)) {
                return $this->baselineCache[$cacheKey] = ['valid' => false, 'error' => 'HOST_BASELINE_SIGNATURE_INVALID: Key unauthorized.', 'files' => []];
            }
            $pk = $key->publicKeyRawBytes;
            $files = $data['files'];
            ksort($files, SORT_STRING);
            $filesObj = new \stdClass();
            foreach ($files as $fk => $fv) {
                $filesObj->{$fk} = (string)$fv;
            }
            $msg = "UAOS-HOST-BASELINE-V1\n" . $this->codec->encodeObjectMap(['files' => $filesObj]);
            if (strlen($pk) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || !is_string($sig) || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES || !sodium_crypto_sign_verify_detached($sig, $msg, $pk)) {
                return $this->baselineCache[$cacheKey] = ['valid' => false, 'error' => 'HOST_BASELINE_SIGNATURE_INVALID: Bad Ed25519 signature.', 'files' => []];
            }
            return $this->baselineCache[$cacheKey] = ['valid' => true, 'error' => null, 'files' => array_map('strval', $files)];
        } catch (\Throwable $e) {
            return $this->baselineCache[$cacheKey] = ['valid' => false, 'error' => 'HOST_BASELINE_SIGNATURE_INVALID: ' . $e->getMessage(), 'files' => []];
        }
    }

    private function startsWithAny(string $path, array $prefixes): bool
    {
        foreach ($prefixes as $prefix) {
            if (str_starts_with($path, $prefix)) {
                return true;
            }
        }
        return false;
    }

    private function isExecutable(string $path): bool
    {
        return in_array(strtolower(pathinfo($path, PATHINFO_EXTENSION)), self::EXECUTABLE_EXTS, true);
    }
}
