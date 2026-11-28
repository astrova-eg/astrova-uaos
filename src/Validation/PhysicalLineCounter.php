<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

/**
 * Implements deterministic Section 6.1 physical line counting across all 8 boundary vectors.
 */
final class PhysicalLineCounter
{
    public function countString(string $content): int
    {
        if ($content === '') {
            return 0;
        }
        $normalized = str_replace(["\r\n", "\r"], "\n", $content);
        if (str_ends_with($normalized, "\n")) {
            $normalized = substr($normalized, 0, -1);
        }
        return substr_count($normalized, "\n") + 1;
    }

    public function countFile(string $filePath): int
    {
        if (!is_file($filePath) || !is_readable($filePath)) {
            return 0;
        }
        $content = file_get_contents($filePath);
        return is_string($content) ? $this->countString($content) : 0;
    }
}
