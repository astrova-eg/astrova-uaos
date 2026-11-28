<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Laravel;

use UniversalAgentOS\Exceptions\LaravelIntegrationException;
use UniversalAgentOS\Runtime\Bootstrap\LaravelPresenceGuard;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies zero Illuminate stub-aliasing shims and clean standalone PHP isolation (REM-H-04).
 */
final class NoClassAliasPollutionTest
{
    public static function run(): void
    {
        $root = dirname(__DIR__, 3);
        self::assertNoBannedStubsAcrossTree($root);
        self::assertCoreNamespacesFreeOfLaravel($root);
        self::assertPurePhpSubprocessIsolation($root);
    }

    private static function assertNoBannedStubsAcrossTree(string $root): void
    {
        $banned = ['class_' . 'alias', 'BaseCommand' . 'Stub', 'BaseService' . 'Provider'];
        foreach (['src', 'bin', 'tests'] as $sub) {
            $dir = $root . DIRECTORY_SEPARATOR . $sub;
            if (!is_dir($dir)) {
                continue;
            }
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir));
            foreach ($it as $file) {
                if (!$file instanceof \SplFileInfo || !$file->isFile() || $file->getExtension() !== 'php') {
                    continue;
                }
                $contents = (string)file_get_contents($file->getPathname());
                foreach ($banned as $needle) {
                    Assert::assertFalse(
                        str_contains($contents, $needle),
                        "Banned symbol '{$needle}' must not appear in {$file->getPathname()}"
                    );
                }
            }
        }
    }

    private static function assertCoreNamespacesFreeOfLaravel(string $root): void
    {
        $coreDirs = [
            'src/Adapters', 'src/Audit', 'src/Contracts', 'src/Discovery',
            'src/DTO', 'src/Exceptions', 'src/Governance', 'src/Mcp',
            'src/Persistence', 'src/Research', 'src/Security', 'src/Validation',
        ];
        foreach ($coreDirs as $rel) {
            $dir = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel);
            if (!is_dir($dir)) {
                continue;
            }
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir));
            foreach ($it as $file) {
                if (!$file instanceof \SplFileInfo || !$file->isFile() || $file->getExtension() !== 'php') {
                    continue;
                }
                $contents = (string)file_get_contents($file->getPathname());
                Assert::assertFalse(
                    str_contains($contents, 'UniversalAgentOS\\Laravel\\') || str_contains($contents, 'use Illuminate\\'),
                    "Core file {$file->getPathname()} must not couple to Illuminate or UniversalAgentOS\\Laravel"
                );
            }
        }

        Assert::assertFalse(LaravelPresenceGuard::isLaravelAvailable(), 'Standalone PHP has no Laravel available');
        Assert::assertThrows(
            LaravelIntegrationException::class,
            static fn () => LaravelPresenceGuard::assertAvailable('test_artisan_bridge'),
            'LaravelPresenceGuard fails closed with LaravelIntegrationException when Laravel is absent'
        );
        Assert::assertFalse(class_exists(\Illuminate\Support\ServiceProvider::class, false), 'ServiceProvider stays undefined');
        Assert::assertFalse(class_exists(\Illuminate\Console\Command::class, false), 'Command stays undefined');
    }

    private static function assertPurePhpSubprocessIsolation(string $root): void
    {
        $autoload = str_replace('\\', '/', $root . '/vendor/autoload.php');
        $script = <<<'PHP'
require '__AUTOLOAD__';
new \UniversalAgentOS\Runtime\PathResolver(projectRootDir: '__ROOT__');
new \UniversalAgentOS\Runtime\TaskEnvelope('T-ISO', 'Inspect isolation', null, 1);
$ok = !class_exists(\Illuminate\Support\ServiceProvider::class, false)
   && !class_exists(\Illuminate\Console\Command::class, false)
   && !\UniversalAgentOS\Runtime\Bootstrap\LaravelPresenceGuard::isLaravelAvailable();
try {
    \UniversalAgentOS\Runtime\Bootstrap\LaravelPresenceGuard::assertAvailable('probe');
    echo "ERR_NO_THROW";
    exit(1);
} catch (\UniversalAgentOS\Exceptions\LaravelIntegrationException $e) {
    $stillClean = !class_exists(\Illuminate\Support\ServiceProvider::class, false)
               && !class_exists(\Illuminate\Console\Command::class, false);
    echo ($ok && $stillClean) ? "ISOLATED_OK" : "POLLUTED";
}
PHP;
        $code = str_replace(['__AUTOLOAD__', '__ROOT__'], [$autoload, str_replace('\\', '/', $root)], $script);
        $proc = proc_open([PHP_BINARY, '-r', $code], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root, null, ['bypass_shell' => true]);
        $out = is_resource($proc) ? trim((string)stream_get_contents($pipes[1])) : '';
        $err = is_resource($proc) ? trim((string)stream_get_contents($pipes[2])) : '';
        if (is_resource($proc)) {
            fclose($pipes[0]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($proc);
        }
        Assert::assertEquals('ISOLATED_OK', $out, "Subprocess pure-PHP isolation check failed (stderr: {$err})");
    }
}
