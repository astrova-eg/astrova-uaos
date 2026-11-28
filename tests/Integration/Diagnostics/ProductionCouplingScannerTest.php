<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Integration\Diagnostics;

use UniversalAgentOS\Diagnostics\ProductionCouplingScanner;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies ProductionCouplingScanner passes clean Laravel trees and detects prohibited prod coupling (REM-G-01).
 */
final class ProductionCouplingScannerTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_scan_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/app/Http/Controllers', 0755, true);
        mkdir($tmp . '/bootstrap/cache', 0755, true);
        file_put_contents($tmp . '/composer.json', json_encode(['name' => 'acme/app', 'require-dev' => ['universal-agent-os/agent-os' => '^2.0']]));
        file_put_contents($tmp . '/bootstrap/providers.php', "<?php\nreturn [App\\Providers\\AppServiceProvider::class];\n");
        file_put_contents($tmp . '/bootstrap/cache/packages.php', "<?php\nreturn ['laravel/tinker' => []];\n");
        file_put_contents($tmp . '/app/Http/Controllers/HomeController.php', "<?php\nnamespace App\\Http\\Controllers;\nclass HomeController {}\n");

        try {
            $scanner = new ProductionCouplingScanner();
            $clean = $scanner->scanLaravelHost($tmp);
            Assert::assertTrue($clean['passed'], 'Clean Laravel app passes ProductionCouplingScanner');
            Assert::assertEquals(0, $clean['violation_count'], 'Zero violations on clean tree');

            file_put_contents($tmp . '/bootstrap/providers.php', "<?php\nreturn [UniversalAgentOS\\Laravel\\UniversalAgentOSServiceProvider::class];\n");
            Assert::assertFalse($scanner->scanLaravelHost($tmp)['passed'], 'Flags UniversalAgentOS in bootstrap/providers.php');
            file_put_contents($tmp . '/bootstrap/providers.php', "<?php\nreturn [];\n");

            file_put_contents($tmp . '/bootstrap/cache/packages.php', "<?php\nreturn ['universal-agent-os/agent-os' => ['providers' => ['UniversalAgentOS\\\\Laravel\\\\ServiceProvider']]];\n");
            Assert::assertFalse($scanner->scanLaravelHost($tmp)['passed'], 'Flags UniversalAgentOS in bootstrap/cache/packages.php');
        } finally {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
            @rmdir($tmp);
        }
    }
}
