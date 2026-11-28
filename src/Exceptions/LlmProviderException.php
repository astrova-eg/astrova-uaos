<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Base exception for provider-neutral LLM transport, configuration, and execution failures.
 */
class LlmProviderException extends AgentOSException
{
    public const STATUS_FAILED = 'FAILED';
    public const CODE_LLM_PROVIDER_ERROR = 'LLM_PROVIDER_ERROR';
}
