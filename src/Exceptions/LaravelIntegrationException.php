<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when Laravel framework classes are invoked in standalone non-Laravel runtime contexts.
 */
class LaravelIntegrationException extends AgentOSException
{
    public const STATUS_BLOCKED = 'BLOCKED';
    public const CODE_LARAVEL_ABSENT = 'LARAVEL_FRAMEWORK_ABSENT';
    public const CODE_PRODUCTION_COUPLING = 'LARAVEL_PRODUCTION_COUPLING';
}
