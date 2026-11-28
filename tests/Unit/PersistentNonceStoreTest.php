<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit;

use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Exceptions\NonceReplayException;
use UniversalAgentOS\Tests\Assert;

class PersistentNonceStoreTest
{
    public static function run(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_nonce_test_' . bin2hex(random_bytes(4));
        mkdir($tmpDir . '/.agent-os/state', 0755, true);
        file_put_contents($tmpDir . '/composer.json', '{}');

        try {
            $resolver = new PathResolver(projectRootDir: $tmpDir, programDataBaseDir: $tmpDir . '/programdata');
            $store = new PersistentNonceStore($resolver);
            $diag = $store->getDiagnostics();
            Assert::assertEquals('sqlite_wal', $diag['backend'], 'Uses authoritative sqlite_wal backend');
            Assert::assertStringContains('uaos.sqlite', (string)$diag['sqlite_path'], 'Database path is unified uaos.sqlite');

            $nonce = bin2hex(random_bytes(16));
            $taskId = 'TASK-NONCE-001';
            $expiresAt = time() + 3600;

            Assert::assertFalse($store->isConsumed($nonce), 'Fresh nonce is not marked consumed');
            Assert::assertTrue($store->consumeNonce($nonce, $taskId, $expiresAt), 'Fresh nonce is consumed successfully');
            Assert::assertTrue($store->isConsumed($nonce), 'Consumed nonce is verified consumed');

            Assert::assertThrows(NonceReplayException::class, function () use ($store, $nonce, $taskId, $expiresAt) {
                $store->consumeNonce($nonce, $taskId, $expiresAt);
            }, 'Consuming duplicate nonce throws NonceReplayException');

            Assert::assertThrows(NonceReplayException::class, function () use ($store, $taskId) {
                $store->consumeNonce(bin2hex(random_bytes(16)), $taskId, time() - 100);
            }, 'Consuming expired nonce throws NonceReplayException');
        } finally {
            self::rmDir($tmpDir);
        }
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) return;
        foreach (scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') continue;
            $p = $dir . DIRECTORY_SEPARATOR . $item;
            is_dir($p) ? self::rmDir($p) : (@chmod($p, 0666) && @unlink($p));
        }
        @rmdir($dir);
    }
}
