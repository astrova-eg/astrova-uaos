<?php

declare(strict_types=1);

namespace UniversalAgentOS\Verification\Assurance;

use UniversalAgentOS\Tests\Assert;

/**
 * Dual-environment compatibility proof: zero runtime alias stubs, pure-PHP isolation, sequential late Laravel load, & host inspection (REM-H-06).
 */
final class LaravelDecouplingAndAliasTest
{
    public static function run(): void
    {
        $root = dirname(__DIR__, 2);
        $banned = ['class_' . 'alias', 'BaseCommand' . 'Stub', 'BaseService' . 'Provider'];
        foreach (['src', 'bin', 'verification'] as $dir) {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . '/' . $dir, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $f) {
                if (!$f->isFile() || $f->getExtension() !== 'php') { continue; }
                $src = (string)file_get_contents($f->getPathname());
                foreach ($banned as $b) {
                    Assert::assertFalse(str_contains($src, $b), "Banned symbol {$b} absent from {$f->getFilename()}");
                }
            }
        }

        foreach (['Adapters', 'Audit', 'Contracts', 'Diagnostics', 'Discovery', 'DTO', 'Exceptions', 'Governance', 'Mcp', 'Persistence', 'Provisioning', 'Research', 'Runtime', 'Security', 'Validation'] as $sub) {
            if (!is_dir($root . '/src/' . $sub)) { continue; }
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . '/src/' . $sub, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $f) {
                if (!$f->isFile() || $f->getExtension() !== 'php') { continue; }
                $src = (string)file_get_contents($f->getPathname());
                Assert::assertFalse(str_contains($src, 'use Illuminate\\') || str_contains($src, 'UniversalAgentOS\\Laravel\\'), "Core module {$sub}/{$f->getFilename()} free of Laravel refs");
            }
        }

        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_h06_' . bin2hex(random_bytes(4));
        mkdir($tmp, 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');
        try {
            $probe = StandaloneCliSmokeProbe::probeVersionAndInit($tmp);
            Assert::assertEquals(0, $probe['exit_code'], 'Pure-PHP StandaloneCliSmokeProbe exited 0');
            Assert::assertEquals([], $probe['declared_illuminate'], 'Zero Illuminate classes declared in pure-PHP CLI run');

            $la = getenv('UAOS_LARAVEL_VENDOR_AUTOLOAD') ?: 'C:/laragon/www/project/vendor/autoload.php';
            if (is_file($la)) {
                $script = str_replace(['__UA__', '__LA__'], [str_replace('\\', '/', $root . '/vendor/autoload.php'), str_replace('\\', '/', $la)], <<<'PHP'
require '__UA__';
try { \UniversalAgentOS\Runtime\Bootstrap\LaravelPresenceGuard::assertAvailable('seq_test'); exit(9); } catch (\UniversalAgentOS\Exceptions\LaravelIntegrationException) {}
if (class_exists(\Illuminate\Support\ServiceProvider::class, false)) { echo "POLLUTED"; exit(1); }
require '__LA__';
$app = new class { public function runningInConsole(): bool { return true; } public function singleton(string $k, callable $f): void {} public function alias(string $k, string $a): void {} };
$sp = new \UniversalAgentOS\Laravel\UniversalAgentOSServiceProvider($app);
$sp->register(); $sp->boot();
echo ($sp instanceof \Illuminate\Support\ServiceProvider) ? "SEQ_OK" : "SEQ_FAIL";
PHP);
                $proc = proc_open([PHP_BINARY, '-r', $script], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root, null, ['bypass_shell' => true]);
                $out = is_resource($proc) ? trim((string)stream_get_contents($pipes[1])) : '';
                if (is_resource($proc)) { fclose($pipes[0]); fclose($pipes[1]); fclose($pipes[2]); proc_close($proc); }
                Assert::assertEquals('SEQ_OK', $out, "Sequential UAOS fail -> late real Laravel load succeeded without collision: {$out}");
            }
        } finally {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
            @rmdir($tmp);
        }
    }
}
