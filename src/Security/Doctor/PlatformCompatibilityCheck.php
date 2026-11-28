<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Doctor;

use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Verifies OS, 64-bit PHP runtime, NTFS fixed volume, required extensions, Win32 binaries, and JCS v2 vectors (REM-E-03).
 */
final class PlatformCompatibilityCheck
{
    private const REQUIRED_EXTENSIONS = ['json', 'hash', 'mbstring', 'sodium', 'pdo_sqlite', 'intl', 'curl'];
    private const NATIVE_BINARIES = ['uaos-fs-guard.exe', 'uaos-win32-pipe.exe', 'uaos-proc-launch.exe'];

    /**
     * @param array<int, string>|null $loadedExtensions
     * @param callable(string):array{drive_type: string, format: string}|null $volumeProbe
     */
    public function __construct(
        private readonly ?string $osFamily = null,
        private readonly ?int $intSize = null,
        private readonly ?string $phpVersion = null,
        private readonly ?array $loadedExtensions = null,
        private readonly mixed $volumeProbe = null,
        private readonly ?string $uaosBinDir = null
    ) {
    }

    /** @return array<int, array<string, mixed>> */
    public function evaluate(string $projectRoot): array
    {
        $os = $this->osFamily ?? PHP_OS_FAMILY;
        $intSize = $this->intSize ?? PHP_INT_SIZE;
        $phpVer = $this->phpVersion ?? PHP_VERSION;

        $checks = [];
        $osOk = $os === 'Windows';
        $checks[] = $this->result('platform_os', $osOk, 'PLATFORM_ARCHITECTURE_UNSUPPORTED', $osOk ? "Host OS '{$os}' supported." : "Unsupported OS '{$os}'; UAOS execution requires Windows x64 NTFS.");

        $archOk = $intSize >= 8 && version_compare($phpVer, '8.2.0', '>=');
        $checks[] = $this->result('platform_architecture', $archOk, 'PLATFORM_ARCHITECTURE_UNSUPPORTED', $archOk ? "PHP {$phpVer} (64-bit, INT_SIZE={$intSize}) verified." : "Requires 64-bit PHP >= 8.2 (got PHP {$phpVer}, INT_SIZE={$intSize}).");

        $missing = [];
        foreach (self::REQUIRED_EXTENSIONS as $ext) {
            $loaded = $this->loadedExtensions !== null ? in_array($ext, $this->loadedExtensions, true) : extension_loaded($ext);
            if (!$loaded) { $missing[] = $ext; }
        }
        if ($this->loadedExtensions === null && !class_exists(\Normalizer::class)) { $missing[] = 'intl(Normalizer)'; }
        $checks[] = $this->result('required_extensions', $missing === [], 'ENVIRONMENT_UNCOMPATIBLE', $missing === [] ? 'All mandatory PHP extensions loaded.' : 'Missing required extensions: ' . implode(', ', $missing));

        $checks[] = $this->checkNtfsVolume($projectRoot, $os);
        $checks[] = $this->checkOpenBasedir($projectRoot);
        $checks[] = $this->checkNativeBinaries();
        $checks[] = $this->checkJcsVectors();
        return $checks;
    }

    /** @return array<string, mixed> */
    private function checkNtfsVolume(string $projectRoot, string $os): array
    {
        if (str_starts_with($projectRoot, '\\\\') || str_starts_with($projectRoot, '//')) {
            return $this->result('ntfs_local_volume', false, 'ENVIRONMENT_UNCOMPATIBLE', 'Network UNC paths rejected; local fixed NTFS required.');
        }
        if ($os !== 'Windows') {
            return $this->result('ntfs_local_volume', false, 'PLATFORM_ARCHITECTURE_UNSUPPORTED', 'NTFS volume check requires Windows host.');
        }
        $drive = preg_match('/^([A-Za-z]:)/', $projectRoot, $m) === 1 ? strtoupper($m[1]) : 'C:';
        $info = $this->probeDrive($drive);
        $ok = strtoupper($info['format']) === 'NTFS' && strtoupper($info['drive_type']) === 'FIXED';
        return $this->result('ntfs_local_volume', $ok, 'ENVIRONMENT_UNCOMPATIBLE', $ok ? "Drive {$drive} verified as local Fixed NTFS." : "Drive {$drive} is {$info['format']}/{$info['drive_type']}; local Fixed NTFS required.");
    }

    /** @return array{drive_type: string, format: string} */
    private function probeDrive(string $drive): array
    {
        if (is_callable($this->volumeProbe)) {
            return ($this->volumeProbe)($drive);
        }
        $cmd = ['powershell', '-NoProfile', '-NonInteractive', '-Command', "\$d=[System.IO.DriveInfo]::new('{$drive}'); Write-Output (\$d.DriveFormat + '|' + \$d.DriveType)"];
        $proc = @proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, null, ['bypass_shell' => true]);
        if (!is_resource($proc)) { return ['format' => 'UNKNOWN', 'drive_type' => 'UNKNOWN']; }
        fclose($pipes[0]);
        $out = trim((string)stream_get_contents($pipes[1]));
        fclose($pipes[1]); fclose($pipes[2]); proc_close($proc);
        $parts = explode('|', $out, 2);
        return ['format' => $parts[0] ?? 'UNKNOWN', 'drive_type' => $parts[1] ?? 'UNKNOWN'];
    }

    /** @return array<string, mixed> */
    private function checkOpenBasedir(string $projectRoot): array
    {
        $ob = trim((string)ini_get('open_basedir'));
        if ($ob === '') { return $this->result('open_basedir', true, 'OK', 'open_basedir unrestricted for ProgramData/workspace access.'); }
        $allowed = explode(PATH_SEPARATOR, strtolower(str_replace('\\', '/', $ob)));
        $normRoot = strtolower(str_replace('\\', '/', $projectRoot));
        foreach ($allowed as $p) {
            if ($p !== '' && str_starts_with($normRoot, rtrim($p, '/'))) {
                return $this->result('open_basedir', true, 'OK', 'open_basedir permits project workspace.');
            }
        }
        return $this->result('open_basedir', false, 'ENVIRONMENT_UNCOMPATIBLE', 'open_basedir blocks access to project workspace root.');
    }

    /** @return array<string, mixed> */
    private function checkNativeBinaries(): array
    {
        $dir = $this->uaosBinDir ?? (dirname(__DIR__, 3) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'win32');
        $hashes = [];
        $bad = [];
        foreach (self::NATIVE_BINARIES as $bin) {
            $p = $dir . DIRECTORY_SEPARATOR . $bin;
            $head = is_file($p) ? @file_get_contents($p, false, null, 0, 2) : false;
            if (!is_file($p) || $head !== 'MZ' || filesize($p) < 4096) {
                $bad[] = $bin;
                continue;
            }
            $hashes[$bin] = (string)hash_file('sha256', $p);
        }
        return $this->result('native_win32_binaries', $bad === [], 'ENVIRONMENT_UNCOMPATIBLE', $bad === [] ? 'Verified Win32 native binaries: ' . implode(', ', array_keys($hashes)) : 'Missing or corrupt Win32 binary helpers: ' . implode(', ', $bad), ['sha256' => $hashes]);
    }

    /** @return array<string, mixed> */
    private function checkJcsVectors(): array
    {
        $codec = new CanonicalJsonCodec();
        $dupRejected = false;
        try { $codec->decode('{"a":1,"\u0061":2}'); } catch (\Throwable) { $dupRejected = true; }
        $ok = $dupRejected && $codec->encodeObjectMap([]) === '{}' && $codec->encode([]) === '[]';
        return $this->result('jcs_ascii_v2_vectors', $ok, 'ENVIRONMENT_UNCOMPATIBLE', $ok ? 'UAOS-JCS-ASCII-V2 self-test vectors verified.' : 'CanonicalJsonCodec JCS v2 self-test vectors failed.');
    }

    /** @param array<string, mixed> $details @return array<string, mixed> */
    private function result(string $id, bool $ok, string $code, string $message, array $details = []): array
    {
        return ['id' => $id, 'category' => 'platform', 'status' => $ok ? 'PASS' : 'FAIL', 'blocking' => !$ok, 'code' => $ok ? 'OK' : $code, 'message' => $message, 'details' => $details];
    }
}
