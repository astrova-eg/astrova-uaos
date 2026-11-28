<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised on hash chain breaks, ledger conflicts, or audit tampering requiring HARD_LOCK.
 */
class AuditTamperException extends AgentOSException
{
    public const STATUS_HARD_LOCK = 'HARD_LOCK';
    public const CODE_AUDIT_TAMPER_DETECTED = 'AUDIT_TAMPER_DETECTED';
    public const CODE_AUDIT_CONFLICT_REWRITE_ATTEMPT = 'AUDIT_CONFLICT_REWRITE_ATTEMPT';
}
