<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Repository;

use InvalidArgumentException;
use JsonException;
use RuntimeException;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Research\Contracts\SourceRepositoryInterface;
use UniversalAgentOS\Research\Models\SourceAuditRecord;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Models\SourceLifecycleState;
use UniversalAgentOS\Runtime\PathResolver;

/**
 * Persistent repository for source definitions and audit trails using Win32FsGuard atomic commits (REM-F-03).
 */
class SourceRepository implements SourceRepositoryInterface
{
    private string $storageDir;
    private string $sourcesDir;
    private string $historyDir;
    private string $auditDir;
    private string $lifecycleDir;
    private string $locksDir;
    private SourceFileStorage $fileStorage;

    public function __construct(
        ?PathResolverInterface $pathResolver = null,
        ?string $storageDir = null,
        mixed $validator = null,
        ?Win32FsGuardInterface $fsGuard = null
    ) {
        $this->storageDir = ($storageDir !== null && trim($storageDir) !== '')
            ? rtrim(str_replace('/', DIRECTORY_SEPARATOR, $storageDir), DIRECTORY_SEPARATOR)
            : ($pathResolver ?? new PathResolver())->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'research';
        $this->sourcesDir = $this->storageDir . DIRECTORY_SEPARATOR . 'sources';
        $this->historyDir = $this->sourcesDir . DIRECTORY_SEPARATOR . 'history';
        $this->auditDir = $this->sourcesDir . DIRECTORY_SEPARATOR . 'audit';
        $this->lifecycleDir = $this->sourcesDir . DIRECTORY_SEPARATOR . 'lifecycle';
        $this->locksDir = $this->storageDir . DIRECTORY_SEPARATOR . 'locks';
        $this->fileStorage = new SourceFileStorage($fsGuard);
        foreach ([$this->sourcesDir, $this->historyDir, $this->auditDir, $this->lifecycleDir, $this->locksDir] as $dir) {
            if (!is_dir($dir)) { @mkdir($dir, 0755, true); }
        }
    }

    public function save(SourceDefinition $source): string
    {
        $this->assertSafeId($source->sourceId);
        $target = $this->sourcesDir . DIRECTORY_SEPARATOR . $source->sourceId . '.json';
        $lock = $this->locksDir . DIRECTORY_SEPARATOR . 'source-' . $source->sourceId . '.lock';
        try { $json = json_encode($source->toArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR); }
        catch (JsonException $e) { throw new RuntimeException("Serialization failure for source '{$source->sourceId}'.", 0, $e); }
        $this->fileStorage->atomicSaveJson($target, $json, $lock, $this->historyDir, $source->sourceId);
        return $target;
    }

    public function get(string $sourceId): ?SourceDefinition
    {
        $this->assertSafeId($sourceId);
        $path = $this->sourcesDir . DIRECTORY_SEPARATOR . $sourceId . '.json';
        if (!is_file($path) || ($raw = @file_get_contents($path)) === false) { return null; }
        $data = json_decode($raw, true);
        return is_array($data) ? SourceDefinition::fromArray($data) : null;
    }

    public function has(string $sourceId): bool
    {
        $this->assertSafeId($sourceId);
        return is_file($this->sourcesDir . DIRECTORY_SEPARATOR . $sourceId . '.json');
    }

    public function remove(string $sourceId): bool
    {
        $this->assertSafeId($sourceId);
        $state = $this->lifecycleDir . DIRECTORY_SEPARATOR . $sourceId . '.state';
        if (is_file($state)) { @unlink($state); }
        $path = $this->sourcesDir . DIRECTORY_SEPARATOR . $sourceId . '.json';
        return is_file($path) ? @unlink($path) : false;
    }

    public function getLifecycleState(string $sourceId): string
    {
        $this->assertSafeId($sourceId);
        $path = $this->lifecycleDir . DIRECTORY_SEPARATOR . $sourceId . '.state';
        if (is_file($path)) {
            $val = trim((string)@file_get_contents($path));
            if ($val !== '' && SourceLifecycleState::isValid($val)) { return $val; }
        }
        $s = $this->get($sourceId);
        return ($s !== null && $s->status === SourceDefinition::STATUS_DEPRECATED)
            ? SourceLifecycleState::STATE_DEPRECATED : SourceLifecycleState::STATE_ACTIVE;
    }

    public function setLifecycleState(string $sourceId, string $state): void
    {
        $this->assertSafeId($sourceId);
        if (!SourceLifecycleState::isValid($state)) { throw new InvalidArgumentException("Invalid lifecycle state '{$state}'."); }
        @file_put_contents($this->lifecycleDir . DIRECTORY_SEPARATOR . $sourceId . '.state', $state, LOCK_EX);
    }

    public function recordAudit(SourceAuditRecord $record): void
    {
        $this->assertSafeId($record->sourceId);
        @file_put_contents($this->auditDir . DIRECTORY_SEPARATOR . $record->sourceId . '.jsonl', json_encode($record->toArray(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n", FILE_APPEND | LOCK_EX);
    }

    public function getAuditHistory(string $sourceId): array
    {
        $this->assertSafeId($sourceId);
        $path = $this->auditDir . DIRECTORY_SEPARATOR . $sourceId . '.jsonl';
        $lines = is_file($path) ? (@file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []) : [];
        return array_values(array_filter(array_map(static fn (string $line): ?SourceAuditRecord => is_array($d = json_decode($line, true)) ? SourceAuditRecord::fromArray($d) : null, $lines)));
    }

    public function all(array $criteria = []): array
    {
        $out = [];
        foreach ((@scandir($this->sourcesDir) ?: []) as $f) {
            if (!str_ends_with($f, '.json') || str_starts_with($f, '.')) { continue; }
            $src = $this->get(substr($f, 0, -5));
            if ($src !== null && $this->matches($src, $criteria)) { $out[] = $src; }
        }
        return $out;
    }

    private function matches(SourceDefinition $s, array $c): bool
    {
        return (!isset($c['domain']) || in_array($c['domain'], $s->domains, true))
            && (!isset($c['status']) || $s->status === $c['status'])
            && (!isset($c['lifecycle_state']) || $this->getLifecycleState($s->sourceId) === $c['lifecycle_state'])
            && (!isset($c['category_type']) || $s->categoryType === $c['category_type'])
            && (!isset($c['authority_tier']) || $s->authorityTier === (int)$c['authority_tier']);
    }

    private function assertSafeId(string $id): void
    {
        if (trim($id) === '' || preg_match('/^[a-zA-Z0-9_-]+$/', $id) !== 1 || str_contains($id, '..')) {
            throw new InvalidArgumentException("Unsafe or invalid identifier: '{$id}'.");
        }
    }
}
