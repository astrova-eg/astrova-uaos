<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

class KeyConfigurationException extends AgentOSException
{
    public const CODE_ARCH_UNSUPPORTED = 'PLATFORM_ARCHITECTURE_UNSUPPORTED';
    public const CODE_MISSING_EXT = 'MISSING_EXTENSION';
    public const CODE_KEY_NOT_FOUND = 'KEY_NOT_FOUND';
    public const CODE_KEY_REVOKED = 'KEY_REVOKED';
    public const CODE_KEY_COMPROMISED = 'KEY_COMPROMISED';
    public const CODE_INVALID_PURPOSE = 'INVALID_KEY_PURPOSE';
    public const CODE_LEGACY_RETIRED = 'LEGACY_SYMMETRIC_KEY_RETIRED';

    public function __construct(
        string $message = '',
        public readonly string $errorCode = 'KEY_CONFIGURATION_ERROR',
        int $code = 0,
        ?\Throwable $previous = null
    ) {
        parent::__construct($message, $code, $previous);
    }
}
