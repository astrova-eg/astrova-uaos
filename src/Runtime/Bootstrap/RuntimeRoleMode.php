<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bootstrap;

use UniversalAgentOS\Exceptions\EnvironmentIncompatibleException;

/**
 * Enumerated runtime execution roles isolating submitter, CLI, worker, and audit privileges (REM-B-03).
 */
enum RuntimeRoleMode: string
{
    case DEV_SUBMITTER = 'dev_submitter';
    case CLI = 'cli';
    case RUNNER = 'runner';
    case AUDIT = 'audit';

    public static function fromString(string $role): self
    {
        return self::tryFrom(strtolower(trim($role)))
            ?? throw new EnvironmentIncompatibleException("Unsupported runtime role mode '{$role}'. Allowed: dev_submitter, cli, runner, audit.");
    }

    public function canExecuteOrchestration(): bool
    {
        return $this === self::CLI || $this === self::RUNNER;
    }

    public function canAccessGovernanceRead(): bool
    {
        return $this !== self::DEV_SUBMITTER;
    }
}
