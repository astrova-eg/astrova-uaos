<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised on transient upstream HTTP 5xx or pre-response socket failures after bounded retries.
 */
class LlmTransientException extends LlmProviderException
{
    public const CODE_LLM_TRANSIENT_FAILURE = 'LLM_TRANSIENT_FAILURE';
}
