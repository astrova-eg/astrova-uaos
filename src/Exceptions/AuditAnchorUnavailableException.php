<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when the isolated trust-anchor daemon or off-host WORM destination is unreachable or unconfirmed.
 */
class AuditAnchorUnavailableException extends AgentOSException
{
    public const STATUS_BLOCKED = 'BLOCKED';
    public const CODE_AUDIT_ANCHOR_UNAVAILABLE = 'AUDIT_ANCHOR_UNAVAILABLE';
    public const CODE_REMOTE_WORM_UNREPLICATED = 'REMOTE_WORM_UNREPLICATED';
}
