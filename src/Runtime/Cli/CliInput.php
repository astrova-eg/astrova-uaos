<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli;

/**
 * Framework-independent normalized CLI command arguments and flags (REM-H-05).
 */
readonly class CliInput
{
    /**
     * @param array<string, mixed> $arguments
     * @param array<string, mixed> $options
     */
    public function __construct(
        public string $commandName,
        public array $arguments = [],
        public array $options = [],
        public ?string $projectRoot = null
    ) {
    }

    public function getArgument(string $key, mixed $default = null): mixed
    {
        return $this->arguments[$key] ?? $default;
    }

    public function getOption(string $key, mixed $default = null): mixed
    {
        return $this->options[$key] ?? $default;
    }
}
