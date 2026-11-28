<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

/**
 * Extracts executable PHP and JavaScript blocks from Blade templates while ignoring data-only scripts.
 */
final class BladeExecutableExtractor
{
    private const IGNORED_SCRIPT_TYPES = ['application/ld+json', 'application/json', 'importmap', 'speculationrules'];

    public function __construct(
        private readonly PhysicalLineCounter $counter = new PhysicalLineCounter()
    ) {
    }

    /** @return array{executable_lines: int, blocks: array<int, string>} */
    public function inspectBlade(string $content): array
    {
        $blocks = [];

        if (preg_match_all('/@php\b(?:\s*\([^)]*\)|(.*?)@endphp)/is', $content, $phpBlocks, PREG_SET_ORDER)) {
            foreach ($phpBlocks as $match) {
                $body = isset($match[1]) && $match[1] !== '' ? trim($match[1], "\r\n") : trim($match[0]);
                if ($body !== '') {
                    $blocks[] = $body;
                }
            }
        }

        if (preg_match_all('/<\?(?:php|=)\s*(.*?)\?>/is', $content, $rawPhp, PREG_SET_ORDER)) {
            foreach ($rawPhp as $match) {
                $body = trim($match[1], "\r\n");
                if ($body !== '') {
                    $blocks[] = $body;
                }
            }
        }

        if (preg_match_all('/<script\b([^>]*)>(.*?)<\/script>/is', $content, $scripts, PREG_SET_ORDER)) {
            foreach ($scripts as $match) {
                if ($this->isDataOnlyScript($match[1])) {
                    continue;
                }
                $body = trim($match[2], "\r\n");
                if ($body !== '') {
                    $blocks[] = $body;
                }
            }
        }

        $total = 0;
        foreach ($blocks as $block) {
            $total += $this->counter->countString($block);
        }

        return ['executable_lines' => $total, 'blocks' => $blocks];
    }

    private function isDataOnlyScript(string $attrs): bool
    {
        if (preg_match('/type\s*=\s*["\']([^"\']+)["\']/i', $attrs, $m) === 1) {
            return in_array(strtolower(trim($m[1])), self::IGNORED_SCRIPT_TYPES, true);
        }
        return false;
    }
}
