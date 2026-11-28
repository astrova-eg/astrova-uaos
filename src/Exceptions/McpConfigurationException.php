<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when MCP server configuration, registry validation, or bare client instantiation fails closed.
 */
class McpConfigurationException extends McpException
{
    public const STATUS_BLOCKED = 'BLOCKED';
    public const CODE_MCP_CONFIGURATION_INVALID = 'MCP_CONFIGURATION_INVALID';
}
