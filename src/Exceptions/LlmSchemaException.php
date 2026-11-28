<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when an LLM endpoint emits malformed, non-conformant, or invalid schema payloads.
 */
class LlmSchemaException extends LlmProviderException
{
    public const CODE_LLM_SCHEMA_INVALID = 'LLM_SCHEMA_INVALID';
}
