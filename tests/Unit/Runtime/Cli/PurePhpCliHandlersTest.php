<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Runtime\Cli;

use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliKernel;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies non-Laravel pure-PHP CLI handlers, zero Illuminate coupling, and thin Artisan wrappers (REM-H-05).
 */
final class PurePhpCliHandlersTest
{
    public static function run(): void
    {
        $root = dirname(__DIR__, 4);
        $cliFiles = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . '/src/Runtime/Cli', \FilesystemIterator::SKIP_DOTS));
        foreach ($cliFiles as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }
            $src = (string)file_get_contents($file->getPathname());
            Assert::assertFalse(str_contains($src, 'Illuminate\\') || str_contains($src, 'UniversalAgentOS\\Laravel\\'), 'Zero Laravel imports in pure CLI file: ' . $file->getFilename());
            Assert::assertTrue(substr_count($src, "\n") <= 150, 'CLI file <= 150 lines: ' . $file->getFilename());
        }

        foreach (glob($root . '/src/Laravel/Commands/AgentOs*.php') ?: [] as $cmdFile) {
            $lines = file($cmdFile) ?: [];
            $code = (string)file_get_contents($cmdFile);
            Assert::assertTrue(count($lines) <= 40, 'Artisan wrapper <= 40 lines: ' . basename($cmdFile));
            Assert::assertStringContains('dispatchPureHandler(', $code, 'Artisan command delegates via dispatchPureHandler: ' . basename($cmdFile));
        }

        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_cli_pure_' . bin2hex(random_bytes(4));
        mkdir($tmp, 0755, true);
        file_put_contents($tmp . '/composer.json', '{"name": "uaos/cli-test", "require": {"php": "^8.2"}}');
        $prevEnv = getenv('AGENT_OS_PROJECT_ROOT');
        putenv('AGENT_OS_PROJECT_ROOT=' . $tmp);

        try {
            $kernel = new CliKernel();
            $out = new CliOutputWriter(false);
            Assert::assertEquals(0, $kernel->run(['agent-os', '--version'], $out), 'CLI --version succeeds');
            Assert::assertFalse(class_exists(\Illuminate\Console\Command::class, false), 'Illuminate Command NOT loaded in pure CLI mode');

            $initOut = new CliOutputWriter(false);
            Assert::assertEquals(0, $kernel->run(['agent-os', 'init'], $initOut), 'Pure CLI init succeeds');
            Assert::assertTrue(is_dir($tmp . '/.agent-os/state'), 'init created .agent-os/state');

            $discOut = new CliOutputWriter(false);
            Assert::assertEquals(0, $kernel->run(['agent-os', 'profile:discover'], $discOut), 'Pure CLI profile:discover succeeds');
            Assert::assertTrue(is_file($tmp . '/.agent-os/project-profile.json'), 'profile:discover created project-profile.json');

            $revOut = new CliOutputWriter(false);
            Assert::assertEquals(0, $kernel->run(['agent-os', 'profile:review'], $revOut), 'Pure CLI profile:review succeeds');

            $docOut = new CliOutputWriter(false);
            $kernel->run(['agent-os', 'doctor', '--json'], $docOut);
            $decoded = json_decode(implode("\n", $docOut->getStdoutLines()), true);
            Assert::assertTrue(is_array($decoded) && isset($decoded['project_hash']), 'Pure CLI doctor emits JSON diagnostics');

            $audOut = new CliOutputWriter(false);
            Assert::assertEquals(1, $kernel->run(['agent-os', 'audit:verify', 'MISSING-RUN', '--root=' . $tmp], $audOut), 'audit:verify fails closed on missing run');

            $g4Out = new CliOutputWriter(false);
            Assert::assertEquals(1, $kernel->run(['agent-os', 'gate4:verify', '{}', '--task=T1'], $g4Out), 'gate4:verify fails closed on invalid token');

            $runOut = new CliOutputWriter(false);
            $runCode = $kernel->run(['agent-os', 'run', '--task=T-PAUSE', '--prompt=Fix minor typo', '--stage=10'], $runOut);
            Assert::assertEquals(3, $runCode, 'Stage 10 CLI run without Gate 4 halts cleanly at AWAITING_GATE4 (exit 3)');
            Assert::assertFalse(class_exists(\Illuminate\Console\Command::class, false), 'Illuminate still unloaded after all pure CLI handlers');

            // Verify real Artisan command parity using Laragon autoloader
            $laravelAutoload = getenv('UAOS_LARAVEL_VENDOR_AUTOLOAD') ?: 'C:/laragon/www/project/vendor/autoload.php';
            if (is_file($laravelAutoload)) {
                $script = str_replace(
                    ['__LA__', '__UR__', '__TMP__'],
                    [str_replace('\\', '/', $laravelAutoload), str_replace('\\', '/', $root), str_replace('\\', '/', $tmp)],
                    <<<'PHP'
require '__LA__';
require '__UR__/vendor/autoload.php';
putenv('AGENT_OS_PROJECT_ROOT=__TMP__');
$buf = new \Symfony\Component\Console\Output\BufferedOutput();
$st = new \Illuminate\Console\OutputStyle(new \Symfony\Component\Console\Input\ArrayInput([]), $buf);
$mk = static function (string $cls, array $o = [], array $a = []) use ($st) {
    return new class($cls, $o, $a, $st) extends \UniversalAgentOS\Laravel\Commands\BaseArtisanCommand {
        private string $c; private array $o; private array $a;
        public function __construct(string $c, array $o, array $a, $st) { $this->c = $c; $this->o = $o; $this->a = $a; $this->output = $st; }
        public function option($k = null) { return $this->o[$k] ?? null; }
        public function argument($k = null) { return $this->a[$k] ?? null; }
        public function callTarget(): int {
            $obj = new ($this->c)();
            return \Closure::bind(fn () => $obj->handle(), $this, $this->c)();
        }
    };
};
$init = new class($st) extends \UniversalAgentOS\Laravel\Commands\AgentOsInitCommand { public function __construct($s){$this->output=$s;} };
$disc = new class($st) extends \UniversalAgentOS\Laravel\Commands\AgentOsProfileDiscoverCommand { public function __construct($s){$this->output=$s;} };
$run = new class($st) extends \UniversalAgentOS\Laravel\Commands\AgentOsRunCommand {
    public function __construct($s){$this->output=$s;}
    public function option($k = null){ return ['prompt' => 'Fix typo', 'stage' => 10][$k] ?? null; }
};
echo $init->handle() . '|' . $disc->handle() . '|' . $run->handle();
PHP
                );
                $proc = proc_open([PHP_BINARY, '-r', $script], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root, null, ['bypass_shell' => true]);
                $pOut = is_resource($proc) ? trim((string)stream_get_contents($pipes[1])) : '';
                if (is_resource($proc)) { fclose($pipes[0]); fclose($pipes[1]); fclose($pipes[2]); proc_close($proc); }
                Assert::assertEquals('0|0|3', $pOut, "Artisan wrappers match pure CLI exit codes cleanly: {$pOut}");
            }
        } finally {
            putenv($prevEnv === false ? 'AGENT_OS_PROJECT_ROOT' : 'AGENT_OS_PROJECT_ROOT=' . $prevEnv);
            gc_collect_cycles();
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
            @rmdir($tmp);
        }
    }
}
