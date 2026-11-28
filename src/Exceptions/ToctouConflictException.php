<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

class ToctouConflictException extends AgentOSException
{
    public const CODE_SHARING_CONFLICT = 'TOCTOU_SHARING_CONFLICT';
    public const CODE_BASE_MISMATCH = 'TOCTOU_BASE_STATE_MISMATCH';
    public const CODE_UNEXPECTED_EXISTS = 'TOCTOU_UNEXPECTED_FILE_EXISTS';
    public const CODE_REPARSE_DENIED = 'REPARSE_POINT_DENIED';
    public const CODE_LOCK_TIMEOUT = 'LOCK_TIMEOUT';
    public const CODE_UNKNOWN_TARGET = 'UNKNOWN_TARGET_STATE';
    public const CODE_HELPER_UNAVAILABLE = 'WIN32_HELPER_UNAVAILABLE';

    public function __construct(
        string $message = '',
        public readonly string $errorCode = self::CODE_BASE_MISMATCH,
        int $code = 0,
        ?\Throwable $previous = null
    ) {
        parent::__construct($message, $code, $previous);
    }
}
