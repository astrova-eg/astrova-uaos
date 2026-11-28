<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when an execution session fails state validation or encounters cancellation/termination bounds.
 */
class ExecutionSessionException extends AgentOSException
{
    public const STATUS_FAILED = 'FAILED';
    public const STATUS_CANCELLED = 'CANCELLED';
    public const CODE_SESSION_INVALID = 'SESSION_INVALID';
}
