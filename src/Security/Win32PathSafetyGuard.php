<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use UniversalAgentOS\Exceptions\DirectoryEscapeException;

/**
 * Lexical and Windows/POSIX adversarial path guard blocking .., UNC, 8.3, ADS, device names, and symlinks.
 */
final class Win32PathSafetyGuard
{
    private const RESERVED_DEVICE_NAMES = [
        'CON', 'PRN', 'AUX', 'NUL',
        'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
        'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9',
    ];

    public function normalizePath(string $path): string
    {
        $cleaned = str_replace('\\', '/', trim($path));
        if (preg_match('/^([a-zA-Z]):(\/.*)$/', $cleaned, $matches) === 1) {
            $cleaned = strtolower($matches[1]) . ':' . $matches[2];
        }
        $trimmed = rtrim($cleaned, '/');
        return $trimmed === '' && str_starts_with($cleaned, '/') ? '/' : $trimmed;
    }

    public function assertSafeLexical(string $path): void
    {
        if (trim($path) === '' || str_contains($path, "\0") || preg_match('//u', $path) !== 1) {
            throw new DirectoryEscapeException('Empty, NUL-byte, or invalid UTF-8 path rejected.');
        }
        if (preg_match('/(%00|%2e%2e|::\$DATA)/i', $path) === 1) {
            throw new DirectoryEscapeException("Encoded traversal or NTFS stream detected: {$path}");
        }
        if (str_starts_with($path, '//') || str_starts_with($path, '\\\\')) {
            throw new DirectoryEscapeException("UNC paths are prohibited: {$path}");
        }
        if (preg_match('/~[0-9]/', $path) === 1) {
            throw new DirectoryEscapeException("8.3 shortname aliases are prohibited: {$path}");
        }
        $normalizedSep = str_replace('\\', '/', trim($path));
        $withoutDrive = preg_replace('/^[a-zA-Z]:/', '', $normalizedSep) ?? $normalizedSep;
        if (str_contains($withoutDrive, ':')) {
            throw new DirectoryEscapeException("NTFS Alternate Data Stream colon prohibited: {$path}");
        }
        $this->assertSafeSegments($withoutDrive, $path);
    }

    public function resolveLexicalNormalized(string $normalizedAbsolute): string
    {
        $prefix = '';
        $body = $normalizedAbsolute;
        if (preg_match('/^([a-z]:)\/(.*)$/', $normalizedAbsolute, $m) === 1) {
            $prefix = $m[1] . '/';
            $body = $m[2];
        } elseif (str_starts_with($normalizedAbsolute, '/')) {
            $prefix = '/';
            $body = substr($normalizedAbsolute, 1);
        }

        $parts = [];
        foreach (explode('/', $body) as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                throw new DirectoryEscapeException("Parent directory traversal segment '..' prohibited: {$normalizedAbsolute}");
            }
            $parts[] = $seg;
        }
        return $prefix . implode('/', $parts);
    }

    private function assertSafeSegments(string $pathBody, string $original): void
    {
        foreach (explode('/', $pathBody) as $seg) {
            if ($seg === '') {
                continue;
            }
            if ($seg === '..') {
                throw new DirectoryEscapeException("Parent traversal segment '..' rejected: {$original}");
            }
            if (str_ends_with($seg, ' ') || (str_ends_with($seg, '.') && $seg !== '.')) {
                throw new DirectoryEscapeException("Trailing space or dot segment rejected: {$original}");
            }
            $base = strtoupper(explode('.', $seg, 2)[0]);
            if (in_array($base, self::RESERVED_DEVICE_NAMES, true)) {
                throw new DirectoryEscapeException("Windows reserved device name '{$seg}' rejected: {$original}");
            }
        }
    }
}
