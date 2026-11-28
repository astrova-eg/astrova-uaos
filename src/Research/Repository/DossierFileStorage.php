<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Repository;

use InvalidArgumentException;
use RuntimeException;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Security\Win32\Win32FsGuard;

/**
 * Containment checks, Win32FsGuard atomic swaps, and directory scans for ResearchDossierRepository.
 */
final class DossierFileStorage
{
    public function __construct(
        private readonly ?Win32FsGuardInterface $fsGuard = null
    ) {
    }

    public function publishFile(string $tempFile, string $targetPath, string $dossierId): void
    {
        $guard = $this->fsGuard ?? new Win32FsGuard();
        if (PHP_OS_FAMILY === 'Windows') {
            try {
                if (file_exists($targetPath)) {
                    $guard->replaceExistingAtomic($targetPath, $tempFile);
                } else {
                    $guard->createNewAtomic(dirname($targetPath), $targetPath, (string)file_get_contents($tempFile));
                    if (is_file($tempFile)) { @unlink($tempFile); }
                }
                return;
            } catch (\Throwable $e) {
                throw new RuntimeException("Atomic publication failed for dossier record: '{$dossierId}'.", 0, $e);
            }
        }
        for ($attempt = 1; $attempt <= 10; $attempt++) {
            if (@rename($tempFile, $targetPath)) { return; }
            if ($attempt < 10) { usleep(20000); }
        }
        throw new RuntimeException("Atomic rename failed for dossier record: '{$dossierId}'.");
    }

    public function resolvePath(string $dir, string $id, string $ext, string $type): string
    {
        $this->assertSafeIdentifier($id, $type);
        $path = $dir . DIRECTORY_SEPARATOR . $id . $ext;
        $normDir = rtrim(str_replace('\\', '/', $dir), '/') . '/';
        if (!str_starts_with(str_replace('\\', '/', $path), $normDir)) {
            throw new InvalidArgumentException('Storage containment boundary escape detected.');
        }
        return $path;
    }

    public function assertSafeIdentifier(string $id, string $type): void
    {
        if (trim($id) === '' || str_contains($id, "\0") || str_contains($id, '/') || str_contains($id, '\\') || str_contains($id, '..')
            || preg_match('/(%00|%2e%2e|::\$DATA|~[0-9])/i', $id) === 1 || preg_match('/^[a-zA-Z0-9_\-]+$/', $id) !== 1) {
            throw new InvalidArgumentException("Identifier {$type} contains prohibited characters or traversal tokens.");
        }
    }

    /** @return array<int, string> */
    public function scanDossierIdsByTaskId(string $dossiersDir, string $taskId): array
    {
        if (!is_dir($dossiersDir) || ($files = scandir($dossiersDir)) === false) { return []; }
        $candidates = [];
        foreach ($files as $file) {
            if ($file === '.' || $file === '..' || !str_ends_with($file, '.json') || str_starts_with($file, '.')) { continue; }
            $raw = @file_get_contents($dossiersDir . DIRECTORY_SEPARATOR . $file);
            $data = is_string($raw) ? json_decode($raw, true) : null;
            if (is_array($data) && ($data['task_id'] ?? null) === $taskId) {
                $candidates[] = ['dossier_id' => (string)($data['dossier_id'] ?? substr($file, 0, -5)), 'researched_at' => (string)($data['researched_at'] ?? '')];
            }
        }
        usort($candidates, static fn ($a, $b) => strcmp($b['researched_at'], $a['researched_at']));
        return array_column($candidates, 'dossier_id');
    }
}
