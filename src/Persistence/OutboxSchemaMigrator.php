<?php

declare(strict_types=1);

namespace UniversalAgentOS\Persistence;

use PDO;

/**
 * Idempotently upgrades uaos_audit_outbox with idempotency, digest, and retry metadata columns (REM-H-02).
 */
final class OutboxSchemaMigrator
{
    private const EXTRA_COLUMNS = [
        'idempotency_key' => 'TEXT',
        'result_digest_sha256' => "TEXT NOT NULL DEFAULT ''",
        'next_retry_at_utc' => 'INTEGER NULL',
        'confirmed_audit_seq' => 'INTEGER NULL',
        'confirmed_entry_hash' => 'TEXT NULL',
        'confirmed_anchor_receipt_hash' => 'TEXT NULL',
        'confirmed_at_utc' => 'TEXT NULL',
    ];

    public static function ensureOutboxSchema(PDO $pdo): void
    {
        $cols = $pdo->query('PRAGMA table_info(uaos_audit_outbox)')->fetchAll(PDO::FETCH_ASSOC);
        if ($cols === []) {
            return;
        }
        $existing = [];
        foreach ($cols as $col) {
            $existing[(string)$col['name']] = true;
        }
        foreach (self::EXTRA_COLUMNS as $name => $ddl) {
            if (!isset($existing[$name])) {
                $pdo->exec("ALTER TABLE uaos_audit_outbox ADD COLUMN {$name} {$ddl}");
            }
        }
        $pdo->exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_uaos_outbox_idem ON uaos_audit_outbox(idempotency_key) WHERE idempotency_key IS NOT NULL');
    }
}
