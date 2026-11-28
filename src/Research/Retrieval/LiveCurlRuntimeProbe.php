<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Retrieval;

use UniversalAgentOS\Contracts\Retrieval\CurlRuntimeProbeInterface;

/**
 * Live PHP ext-curl runtime probe without mutable global test switches (REM-H-08).
 */
final class LiveCurlRuntimeProbe implements CurlRuntimeProbeInterface
{
    public function isAvailable(): bool
    {
        return extension_loaded('curl');
    }
}
