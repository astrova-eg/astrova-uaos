<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

class NonceMigrationConflictException extends AgentOSException
{
    public const CODE_MIGRATION_CONFLICT = 'NONCE_MIGRATION_CONFLICT';
    public const CODE_ARCHIVAL_HARD_LOCK = 'ARCHIVAL_CONFLICT_HARD_LOCK';

    public function __construct(
        string $message = '',
        public readonly string $errorCode = self::CODE_MIGRATION_CONFLICT,
        int $code = 0,
        ?\Throwable $previous = null
    ) {
        parent::__construct($message, $code, $previous);
    }
}
