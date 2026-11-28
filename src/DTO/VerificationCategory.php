<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Verification suite category taxonomy matching Master Plan Section 19.
 */
enum VerificationCategory: string
{
    case SYNTAX_CHECK = 'SYNTAX_CHECK';
    case GOVERNANCE_CHECK = 'GOVERNANCE_CHECK';
    case BUILD_CHECK = 'BUILD_CHECK';
    case BEHAVIORAL_SUITE = 'BEHAVIORAL_SUITE';
    case SECURITY_SUITE = 'SECURITY_SUITE';
}
