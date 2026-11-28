<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Laravel;

use UniversalAgentOS\Tests\Assert;

/**
 * Verifies UniversalAgentOSServiceProvider strict dev-console isolation & zero HTTP/prod registration (REM-G-01).
 */
final class ServiceProviderDevOnlyTest
{
    public static function run(): void
    {
        $root = str_replace('\\', '/', dirname(__DIR__, 3));
        Assert::assertTrue(count(file($root . '/src/Laravel/UniversalAgentOSServiceProvider.php') ?: []) <= 150, 'UniversalAgentOSServiceProvider <= 150 lines');
        Assert::assertTrue(count(file($root . '/src/Laravel/DevConsoleRegistrar.php') ?: []) <= 150, 'DevConsoleRegistrar <= 150 lines');

        // AdapterRegistry requires non-null ToolGatewayInterface (TypeError enforced by PHP type system)
        $ref = new \ReflectionMethod(\UniversalAgentOS\Adapters\AdapterRegistry::class, '__construct');
        $params = $ref->getParameters();
        Assert::assertFalse($params[1]->allowsNull(), 'AdapterRegistry mandates non-null ToolGatewayInterface');

        $laravelAutoload = getenv('UAOS_LARAVEL_VENDOR_AUTOLOAD') ?: 'C:/laragon/www/project/vendor/autoload.php';
        Assert::assertTrue(is_file($laravelAutoload), 'Real Laravel autoload available for dev-only provider check');

        $script = str_replace(['__LA__', '__UR__'], [str_replace('\\', '/', $laravelAutoload), $root], <<<'PHP'
require '__LA__';
require '__UR__/vendor/autoload.php';
$mkApp = static function (bool $console, bool $prod) {
    return new class($console, $prod) {
        public array $bound = []; public array $cmds = [];
        public function __construct(private bool $c, private bool $p) {}
        public function runningInConsole(): bool { return $this->c; }
        public function isProduction(): bool { return $this->p; }
        public function environment(string $e): bool { return $this->p && $e === 'production'; }
        public function singleton(string $k, callable $f): void { $this->bound[] = $k; }
        public function alias(string $k, string $a): void {}
    };
};
$runProv = static function (object $app): array {
    $p = new class($app) extends \UniversalAgentOS\Laravel\UniversalAgentOSServiceProvider {
        public function commands($c): void { $this->app->cmds = is_array($c) ? $c : func_get_args(); }
    };
    $p->register(); $p->boot();
    return [count($app->bound), count($app->cmds)];
};
[$bHttp, $cHttp] = $runProv($mkApp(false, false));
[$bProd, $cProd] = $runProv($mkApp(true, true));
putenv('UAOS_DISABLE_LARAVEL_PROVIDER=true');
[$bDis, $cDis] = $runProv($mkApp(true, false));
putenv('UAOS_DISABLE_LARAVEL_PROVIDER=');
[$bDev, $cDev] = $runProv($mkApp(true, false));
echo "{$bHttp}:{$cHttp}|{$bProd}:{$cProd}|{$bDis}:{$cDis}|{$bDev}:{$cDev}";
PHP);
        $proc = proc_open([PHP_BINARY, '-r', $script], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root, null, ['bypass_shell' => true]);
        $out = is_resource($proc) ? trim((string)stream_get_contents($pipes[1])) : '';
        if (is_resource($proc)) { fclose($pipes[0]); fclose($pipes[1]); fclose($pipes[2]); proc_close($proc); }
        Assert::assertStringContains('0:0|0:0|0:0|', $out, "HTTP/production/disabled contexts register ZERO UAOS services or commands: {$out}");
        Assert::assertFalse(str_ends_with($out, '|0:0'), "Dev console registers UAOS dev services & commands cleanly: {$out}");
    }
}
