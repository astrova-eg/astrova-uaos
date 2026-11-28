<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use UniversalAgentOS\Exceptions\PathResolutionException;

/**
 * Stateless root-precedence detector and canonical project hash helper for PathResolver.
 */
final class ProjectPathLayout
{
    public static function detectPackageResourcesDir(string $packageBaseDir): string
    {
        $candidate = $packageBaseDir . DIRECTORY_SEPARATOR . 'resources';
        if (is_dir($candidate)) {
            $real = realpath($candidate);
            if ($real !== false) {
                return $real;
            }
        }
        throw new PathResolutionException('Canonical package resources/ directory could not be located (legacy dot-agents fallback retired).');
    }

    public static function detectProjectRootDir(string $packageBaseDir, ?string $explicitEnvRoot = null): string
    {
        $env = $explicitEnvRoot ?? getenv('AGENT_OS_PROJECT_ROOT');
        if (is_string($env) && $env !== '' && is_dir($env)) {
            $real = realpath($env);
            if ($real !== false) {
                return $real;
            }
        }

        $cwd = getcwd();
        if ($cwd !== false) {
            $found = self::findMarkerUpward($cwd, ['composer.json', '.agent-os'])
                ?? self::findMarkerUpward($cwd, ['.git']);
            if ($found !== null) {
                return $found;
            }
        }

        $pkgAncestor = dirname($packageBaseDir, 2);
        if (is_dir($pkgAncestor)) {
            $found = self::findMarkerUpward($pkgAncestor, ['composer.json', '.agent-os']);
            if ($found !== null) {
                return $found;
            }
        }

        if (file_exists($packageBaseDir . DIRECTORY_SEPARATOR . 'composer.json')) {
            $real = realpath($packageBaseDir);
            if ($real !== false) {
                return $real;
            }
        }

        throw new PathResolutionException('Host project root could not be determined.');
    }

    public static function computeProjectSha256(string $canonicalRootDir): string
    {
        $normalized = rtrim(strtolower(str_replace('\\', '/', $canonicalRootDir)), '/');
        return hash('sha256', $normalized);
    }

    public static function defaultProgramDataBase(): string
    {
        if (PHP_OS_FAMILY === 'Windows') {
            return 'C:\\ProgramData\\UAOS\\projects';
        }
        return sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos-programdata' . DIRECTORY_SEPARATOR . 'projects';
    }

    /**
     * @param array<int, string> $markers
     */
    private static function findMarkerUpward(string $startDir, array $markers): ?string
    {
        $current = $startDir;
        while (true) {
            foreach ($markers as $marker) {
                $target = $current . DIRECTORY_SEPARATOR . $marker;
                if (file_exists($target) || is_dir($target)) {
                    $real = realpath($current);
                    if ($real !== false) {
                        return $real;
                    }
                }
            }
            $parent = dirname($current);
            if ($parent === $current || $parent === '') {
                break;
            }
            $current = $parent;
        }
        return null;
    }
}
