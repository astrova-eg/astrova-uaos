<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Retrieval;

/**
 * Runtime availability probe for the PHP cURL extension without static global toggles (REM-H-08).
 */
interface CurlRuntimeProbeInterface
{
    public function isAvailable(): bool;
}
