<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when runtime architecture, OS isolation, extensions, or dev-only isolation invariants fail.
 */
class EnvironmentIncompatibleException extends AgentOSException
{
    public const STATUS_BLOCKED = 'BLOCKED';
    public const CODE_PLATFORM_ARCHITECTURE_UNSUPPORTED = 'PLATFORM_ARCHITECTURE_UNSUPPORTED';
    public const CODE_ENVIRONMENT_UNCOMPATIBLE = 'ENVIRONMENT_UNCOMPATIBLE';
    public const CODE_RUNNER_OR_ENV_UNSAFE = 'RUNNER_OR_ENV_UNSAFE';
}
