<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Canonical;

use UniversalAgentOS\Exceptions\KeyConfigurationException;

/**
 * Enforces mandatory 64-bit PHP integer width and required cryptographic/Unicode extensions.
 */
final class PlatformGuard
{
    public static function assert64BitAndExtensions(int $intSize = PHP_INT_SIZE): void
    {
        if ($intSize < 8) {
            throw new KeyConfigurationException(
                'UAOS requires 64-bit PHP (PHP_INT_SIZE >= 8) for deterministic int64 canonicalization.',
                KeyConfigurationException::CODE_ARCH_UNSUPPORTED
            );
        }

        if (!extension_loaded('sodium')) {
            throw new KeyConfigurationException(
                'Required ext-sodium extension is not loaded.',
                KeyConfigurationException::CODE_MISSING_EXT
            );
        }

        if (!extension_loaded('intl') || !class_exists(\Normalizer::class)) {
            throw new KeyConfigurationException(
                'Required ext-intl extension (Normalizer) is not loaded.',
                KeyConfigurationException::CODE_MISSING_EXT
            );
        }
    }
}
