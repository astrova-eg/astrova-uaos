<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when append-only local audit event persistence or flushing fails closed.
 */
class AuditWriteException extends AgentOSException
{
    public const STATUS_FAILED = 'FAILED';
    public const CODE_AUDIT_WRITE_FAILED = 'AUDIT_WRITE_FAILED';
}
