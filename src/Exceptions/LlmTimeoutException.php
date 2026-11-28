<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when connect, request, or stream idle timeouts expire during LLM communication.
 */
class LlmTimeoutException extends LlmProviderException
{
    public const CODE_LLM_TIMEOUT = 'LLM_TIMEOUT';
}
