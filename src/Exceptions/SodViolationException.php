<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when a Separation of Duties matrix rule or self-certification constraint is violated.
 */
class SodViolationException extends AgentOSException
{
    public const STATUS_BLOCKED = 'BLOCKED';
    public const CODE_SOD_VIOLATION = 'SOD_VIOLATION';
}
