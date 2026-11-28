<?php

declare(strict_types=1);

namespace UniversalAgentOS\Laravel\Commands;

use Throwable;
use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;

/**
 * Thin Laravel Artisan command adapter delegating directly to pure-PHP CLI handlers (REM-H-05).
 */
abstract class BaseArtisanCommand extends \Illuminate\Console\Command
{
    /**
     * @param array<string, mixed> $arguments
     * @param array<string, mixed> $options
     */
    protected function dispatchPureHandler(
        CliCommandHandlerInterface $handler,
        string $commandName,
        array $arguments = [],
        array $options = []
    ): int {
        $root = $this->resolveProjectRoot();
        $out = new CliOutputWriter(false);
        $code = $handler->execute(new CliInput($commandName, $arguments, $options, $root), $out);
        foreach ($out->getStdoutLines() as $line) {
            $this->line($line);
        }
        foreach ($out->getStderrLines() as $err) {
            $this->error($err);
        }
        return $code;
    }

    protected function safeArgument(string $key): mixed
    {
        try {
            return $this->argument($key);
        } catch (Throwable) {
            return null;
        }
    }

    protected function safeOption(string $key): mixed
    {
        try {
            return $this->option($key);
        } catch (Throwable) {
            return null;
        }
    }

    private function resolveProjectRoot(): string
    {
        $envRoot = getenv('AGENT_OS_PROJECT_ROOT');
        if (is_string($envRoot) && $envRoot !== '') {
            return $envRoot;
        }
        if (isset($this->laravel) && method_exists($this->laravel, 'basePath')) {
            return (string)$this->laravel->basePath();
        }
        try {
            if (function_exists('base_path')) {
                return (string)base_path();
            }
        } catch (Throwable) {
        }
        return (string)getcwd();
    }
}
