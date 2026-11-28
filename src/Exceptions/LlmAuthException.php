<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised on non-retryable LLM provider authentication or authorization rejections (401/403).
 */
class LlmAuthException extends LlmProviderException
{
    public const STATUS_BLOCKED = 'BLOCKED';
    public const CODE_LLM_AUTH_FAILED = 'LLM_AUTH_FAILED';
}
