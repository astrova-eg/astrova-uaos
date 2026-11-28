<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Exhaustive adapter result persistence and transactional audit confirmation states (REM-H-02).
 */
enum ResultRecordingStatus: string
{
    case PERSISTED_AUDIT_CONFIRMED = 'PERSISTED_AUDIT_CONFIRMED';
    case PERSISTED_AUDIT_PENDING = 'PERSISTED_AUDIT_PENDING';
    case PERSISTENCE_FAILED = 'PERSISTENCE_FAILED';
    case AUDIT_DELIVERY_FAILED_RETRYABLE = 'AUDIT_DELIVERY_FAILED_RETRYABLE';
}
