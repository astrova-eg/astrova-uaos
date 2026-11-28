<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised by AuthorityPolicyInterface when an agent lacks explicit permission for an action.
 */
class AuthorizationDeniedException extends AgentOSException
{
    public const STATUS_BLOCKED = 'BLOCKED';
    public const CODE_AUTHORIZATION_DENIED = 'AUTHORIZATION_DENIED';
    public const CODE_CAPABILITY_ESCALATION_DENIED = 'CAPABILITY_ESCALATION_DENIED';
}
