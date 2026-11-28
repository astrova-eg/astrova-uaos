<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when adapter cancellation or timeout teardown hits an unrecoverable cleanup fault.
 */
class AdapterLifecycleException extends AdapterException
{
    public const STATUS_FAILED = 'FAILED';
    public const CODE_LIFECYCLE_CLEANUP_FAILED = 'LIFECYCLE_CLEANUP_FAILED';
}
