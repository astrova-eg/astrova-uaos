<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when verification execution detects failures, zero executed checks, or skipped assertions.
 */
class VerificationException extends AgentOSException
{
    public const STATUS_VERIFICATION_FAILED = 'VERIFICATION_FAILED';
    public const CODE_VERIFICATION_FAILED = 'VERIFICATION_FAILED';
}
