<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when LLM driver config, allowlisted model definitions, or runner credentials are invalid.
 */
class LlmConfigurationException extends LlmProviderException
{
    public const STATUS_BLOCKED = 'BLOCKED';
    public const CODE_LLM_CONFIG_INVALID = 'LLM_CONFIG_INVALID';
}
