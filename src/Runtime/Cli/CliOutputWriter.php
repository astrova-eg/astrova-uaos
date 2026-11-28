<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli;

/**
 * Framework-independent CLI output accumulator decoupling handlers from Artisan Console (REM-H-05).
 */
final class CliOutputWriter
{
    /** @var array<int, string> */
    private array $stdoutLines = [];

    /** @var array<int, string> */
    private array $stderrLines = [];

    public function __construct(
        private readonly bool $streamDirectly = false
    ) {
    }

    public function info(string $line): void
    {
        $this->stdoutLines[] = $line;
        if ($this->streamDirectly) {
            fwrite(STDOUT, $line . PHP_EOL);
        }
    }

    public function error(string $line): void
    {
        $this->stderrLines[] = $line;
        if ($this->streamDirectly) {
            fwrite(STDERR, $line . PHP_EOL);
        }
    }

    /**
     * @return array<int, string>
     */
    public function getStdoutLines(): array
    {
        return $this->stdoutLines;
    }

    /**
     * @return array<int, string>
     */
    public function getStderrLines(): array
    {
        return $this->stderrLines;
    }
}
