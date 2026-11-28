<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Security;

use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Exceptions\NonceReplayException;
use UniversalAgentOS\Tests\Assert;

class ConcurrencyNonceTest
{
    public static function run(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_conc_nonce_' . bin2hex(random_bytes(4));
        mkdir($tmpDir . '/.agent-os/state', 0755, true);
        file_put_contents($tmpDir . '/composer.json', '{}');

        try {
            $resolver = new PathResolver(projectRootDir: $tmpDir, programDataBaseDir: $tmpDir . '/programdata');
            $store = new PersistentNonceStore($resolver);
            $nonce = bin2hex(random_bytes(16));
            $expiresAt = time() + 3600;

            Assert::assertTrue($store->consumeNonce($nonce, 'TASK-CONC-1', $expiresAt), 'First consumer acquires valid nonce');

            $store2 = new PersistentNonceStore($resolver);
            $rejected = false;
            try {
                $store2->consumeNonce($nonce, 'TASK-CONC-2', $expiresAt);
            } catch (NonceReplayException) {
                $rejected = true;
            }
            Assert::assertTrue($rejected, 'Second concurrent consumer rejected with NonceReplayException');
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
