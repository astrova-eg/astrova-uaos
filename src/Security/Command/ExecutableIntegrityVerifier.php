<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Command;

use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Resolves pinned canonical executable paths outside writable project dirs and verifies SHA-256 checksums pre-spawn.
 */
final class ExecutableIntegrityVerifier
{
    /** @return array{name: string, path: string, sha256: string} */
    public function verifyExecutable(string $rawExe, ?string $projectRoot = null): array
    {
        $trimmed = trim($rawExe);
        if ($trimmed === '' || str_contains($trimmed, '..')) {
            throw new GovernanceViolationException("Unsafe executable specifier '{$rawExe}'.");
        }
        if (str_contains($trimmed, '/') || str_contains($trimmed, '\\')) {
            $real = realpath($trimmed);
            if ($real === false || !is_file($real)) {
                throw new GovernanceViolationException("Pinned executable path does not exist: '{$rawExe}'.");
            }
            $base = strtolower((string)preg_replace('/\.(exe|cmd|bat|phar)$/i', '', basename($real)));
            $this->assertNotWorkspaceLocal($real, $projectRoot);
            $sha = hash_file('sha256', $real);
            if (!is_string($sha)) {
                throw new GovernanceViolationException("Failed hashing executable '{$real}'.");
            }
            return ['name' => $base, 'path' => $real, 'sha256' => $sha];
        }

        $base = strtolower((string)preg_replace('/\.(exe|cmd|bat|phar)$/i', '', $trimmed));
        $resolved = $this->resolveTrustedSystemBinary($base);
        $this->assertNotWorkspaceLocal($resolved, $projectRoot);
        $sha = hash_file('sha256', $resolved);
        if (!is_string($sha)) {
            throw new GovernanceViolationException("Failed hashing resolved executable '{$resolved}'.");
        }
        return ['name' => $base, 'path' => $resolved, 'sha256' => $sha];
    }

    /**
     * Resolves Windows non-PE wrapper executables (such as composer.bat/sh) cleanly to pinned php.exe + composer.phar.
     *
     * @param array{name: string, path: string, sha256: string} $exeInfo
     * @param array<int, string> $tokens
     * @return array{path: string, sha256: string, argv: array<int, string>}
     */
    public function resolveLaunchTarget(array $exeInfo, array $tokens, ?string $projectRoot = null): array
    {
        if ($exeInfo['name'] === 'composer' && PHP_OS_FAMILY === 'Windows' && !str_ends_with(strtolower($exeInfo['path']), '.exe')) {
            $phar = dirname($exeInfo['path']) . DIRECTORY_SEPARATOR . 'composer.phar';
            if (is_file($phar)) {
                $pharInfo = $this->verifyExecutable($phar, $projectRoot);
                $phpInfo = $this->verifyExecutable('php', $projectRoot);
                return ['path' => $phpInfo['path'], 'sha256' => $phpInfo['sha256'], 'argv' => array_merge([$phpInfo['path'], $pharInfo['path']], array_slice($tokens, 1))];
            }
        }
        return ['path' => $exeInfo['path'], 'sha256' => $exeInfo['sha256'], 'argv' => array_merge([$exeInfo['path']], array_slice($tokens, 1))];
    }

    public function assertMatchesSha256(string $exePath, string $expectedSha256): void
    {
        if (!is_file($exePath)) {
            throw new GovernanceViolationException("Pre-launch executable missing: '{$exePath}'.");
        }
        $actual = hash_file('sha256', $exePath);
        if (!is_string($actual) || !hash_equals(strtolower($expectedSha256), strtolower($actual))) {
            throw new GovernanceViolationException("Pre-launch SHA-256 mismatch detected on executable '{$exePath}'.");
        }
    }

    private function resolveTrustedSystemBinary(string $base): string
    {
        if ($base === 'php') {
            $bin = realpath(PHP_BINARY);
            if ($bin !== false && is_file($bin)) {
                return $bin;
            }
        }
        $whichCmd = PHP_OS_FAMILY === 'Windows' ? ['where.exe', $base] : ['which', $base];
        $proc = @proc_open($whichCmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, null, ['bypass_shell' => true]);
        if (is_resource($proc)) {
            fclose($pipes[0]);
            $out = trim((string)stream_get_contents($pipes[1]));
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($proc);
            foreach (preg_split('/\r\n|\r|\n/', $out) ?: [] as $cand) {
                $real = realpath(trim($cand));
                if ($real !== false && is_file($real)) {
                    return $real;
                }
            }
        }
        throw new GovernanceViolationException("Allowlisted executable '{$base}' could not be resolved on host.");
    }

    private function assertNotWorkspaceLocal(string $realPath, ?string $projectRoot): void
    {
        $norm = strtolower(str_replace('\\', '/', $realPath));
        $tmp = strtolower(str_replace('\\', '/', rtrim(sys_get_temp_dir(), '/\\')));
        if ($tmp !== '' && str_starts_with($norm, $tmp . '/')) {
            throw new GovernanceViolationException("Executable inside mutable temp path denied: '{$realPath}'.");
        }
        if ($projectRoot !== null && $projectRoot !== '') {
            $rootReal = realpath($projectRoot);
            if ($rootReal !== false) {
                $rootNorm = strtolower(str_replace('\\', '/', rtrim($rootReal, '/\\')));
                if (str_starts_with($norm, $rootNorm . '/')) {
                    throw new GovernanceViolationException("Workspace-local executable override denied: '{$realPath}'.");
                }
            }
        }
    }
}
