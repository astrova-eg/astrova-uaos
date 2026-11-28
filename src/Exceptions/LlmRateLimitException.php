<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when HTTP 429 rate-limit retries exhaust bounded backoff limits.
 */
class LlmRateLimitException extends LlmProviderException
{
    public const CODE_LLM_RATE_LIMITED = 'LLM_RATE_LIMITED';
}
