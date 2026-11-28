<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Doctor;

use PDO;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;
use UniversalAgentOS\Security\Keys\LegacyKeyTombstoneManager;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Validation\GovernanceTierClassifier;

/**
 * Checks SQLite v2 integrity, B-01/B-02 retirement, key hygiene, Tier C/D integrity, and HD-04 default_agent (REM-E-03).
 */
final class StorageAndKeyIntegrityCheck
{
    /** @return array<int, array<string, mixed>> */
    public function evaluate(PathResolverInterface $resolver, string $projectRoot): array
    {
        $checks = [];
        $stateDir = $resolver->getProjectStateDir();
        $storageDir = $resolver->getProjectStorageDir();

        // 1. Unified uaos.sqlite health & B-01 archival completeness
        $sqlitePath = $stateDir . DIRECTORY_SEPARATOR . 'uaos.sqlite';
        $legacyNonces = $stateDir . DIRECTORY_SEPARATOR . 'nonces.sqlite';
        $checks[] = $this->checkSqliteAndB01($sqlitePath, $legacyNonces);

        // 2. B-02 legacy research_cache.sqlite must be absent
        $cachePath = $storageDir . DIRECTORY_SEPARATOR . 'research' . DIRECTORY_SEPARATOR . 'index' . DIRECTORY_SEPARATOR . 'research_cache.sqlite';
        $hasCache = is_file($cachePath) || is_file($cachePath . '-wal') || is_file($cachePath . '-shm');
        $checks[] = $this->row('legacy_research_cache_absent', !$hasCache, $hasCache ? 'Legacy research_cache.sqlite still active (B-02).' : 'No active legacy research_cache.sqlite detected.');

        // 3. Key hygiene: zero *.key in .secrets/ and zero raw secret env vars
        $tomb = (new LegacyKeyTombstoneManager($resolver))->detectActiveLegacyKeys();
        $envSecret = getenv('AGENT_OS_GATE4_SECRET') !== false || getenv('CORE_GATE4_HUMAN_SECRET') !== false
            || isset($_ENV['AGENT_OS_GATE4_SECRET']) || isset($_ENV['CORE_GATE4_HUMAN_SECRET']);
        $keysClean = $tomb === [] && !$envSecret;
        $checks[] = $this->row('legacy_secrets_absent', $keysClean, $keysClean ? 'Zero legacy *.key files or AGENT_OS_GATE4_SECRET env vars detected.' : 'Detected prohibited legacy symmetric key file or raw Gate 4 secret env var.');

        // 4. .secrets/public/trusted-keys.json validation
        $checks[] = $this->checkTrustedKeys($resolver->getProjectPublicSecretsDir() . DIRECTORY_SEPARATOR . 'trusted-keys.json');

        // 5. Zero runtime .agents/ reliance
        $hasLegacyAgents = is_dir($projectRoot . '/.agents/state') || is_dir($projectRoot . '/.agents/config');
        $checks[] = $this->row('legacy_dot_agents_absent', !$hasLegacyAgents, $hasLegacyAgents ? 'Active .agents/ runtime state/config directory detected.' : 'Zero legacy .agents/ runtime dependency.');

        // 6. Tier C manifest & Tier D registry + default_agent != A01 (HD-04)
        $kp = new PinnedEd25519KeyProvider($resolver);
        $baseline = (new GovernanceTierClassifier($kp))->loadVerifiedBaseline($projectRoot);
        $checks[] = $this->row('tier_c_baseline_integrity', $baseline['error'] === null, $baseline['error'] ?? 'Tier C host baseline manifest clean or not required.');

        $roleIndex = new AgentRoleIndex($resolver, new AuthorityMatrixLoader($resolver));
        $checks[] = $this->checkDefaultAgent($storageDir . DIRECTORY_SEPARATOR . 'config.json', $roleIndex);
        return $checks;
    }

    /** @return array<string, mixed> */
    private function checkSqliteAndB01(string $sqlitePath, string $legacyNonces): array
    {
        if (is_file($legacyNonces) || is_file($legacyNonces . '-wal')) {
            return $this->row('uaos_sqlite_and_b01', false, 'Unarchived legacy nonces.sqlite detected (B-01 archival incomplete).');
        }
        if (!is_file($sqlitePath)) {
            return $this->row('uaos_sqlite_and_b01', true, 'Workspace uaos.sqlite not yet initialized; zero legacy nonces.sqlite present.');
        }
        try {
            $pdo = new PDO('sqlite:' . $sqlitePath, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
            $qc = strtolower((string)$pdo->query('PRAGMA quick_check')->fetchColumn());
            if ($qc !== 'ok') { return $this->row('uaos_sqlite_and_b01', false, "PRAGMA quick_check failed: {$qc}"); }
            $stmt = $pdo->query("SELECT value FROM uaos_schema_meta WHERE key = 'legacy_archival_state'");
            $arch = $stmt !== false ? (string)$stmt->fetchColumn() : '';
            if ($arch !== '' && !in_array($arch, ['NOT_NEEDED', 'ARCHIVED_VERIFIED'], true)) {
                return $this->row('uaos_sqlite_and_b01', false, "B-01 legacy_archival_state incomplete: '{$arch}'.");
            }
            return $this->row('uaos_sqlite_and_b01', true, 'uaos.sqlite quick_check OK and B-01 archival clean.');
        } catch (\Throwable $e) {
            return $this->row('uaos_sqlite_and_b01', false, 'uaos.sqlite inspection error: ' . $e->getMessage());
        }
    }

    /** @return array<string, mixed> */
    private function checkTrustedKeys(string $path): array
    {
        if (!is_file($path)) { return $this->row('trusted_ed25519_keys', true, 'No workspace trusted-keys.json created yet.'); }
        $raw = (string)file_get_contents($path);
        if (str_contains($raw, 'secret_key_b64') || str_contains($raw, 'PRIVATE KEY')) {
            return $this->row('trusted_ed25519_keys', false, 'Private key material detected inside public trusted-keys.json!');
        }
        $data = json_decode($raw, true);
        $valid = is_array($data) && is_array($data['keys'] ?? null);
        return $this->row('trusted_ed25519_keys', $valid, $valid ? 'Pinned Ed25519 public trust store schema valid.' : 'Malformed trusted-keys.json.');
    }

    /** @return array<string, mixed> */
    private function checkDefaultAgent(string $configPath, AgentRoleIndex $roleIndex): array
    {
        if (!is_file($configPath)) { return $this->row('default_agent_authority', true, 'No .agent-os/config.json present yet.'); }
        $cfg = json_decode((string)file_get_contents($configPath), true);
        if (!is_array($cfg)) { return $this->row('default_agent_authority', false, 'Malformed .agent-os/config.json.'); }
        $def = (string)($cfg['default_agent'] ?? $cfg['orchestration']['default_agent'] ?? '');
        if ($def === '' || strtoupper($def) === 'A01' || $roleIndex->findAgent($def) === null) {
            return $this->row('default_agent_authority', false, "Invalid default_agent '{$def}'; must resolve to governed registry identity (HD-04: ORCH-001).");
        }
        return $this->row('default_agent_authority', true, "Configured default_agent '{$def}' verified against canonical registry.");
    }

    /** @return array<string, mixed> */
    private function row(string $id, bool $ok, string $message): array
    {
        return ['id' => $id, 'category' => 'storage_keys', 'status' => $ok ? 'PASS' : 'FAIL', 'blocking' => !$ok, 'code' => $ok ? 'OK' : 'RUNNER_OR_ENV_UNSAFE', 'message' => $message, 'details' => []];
    }
}
