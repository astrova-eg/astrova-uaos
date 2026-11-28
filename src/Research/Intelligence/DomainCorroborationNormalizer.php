<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

/**
 * Deduplicates corroborating citations via PSL effective domain, UTS #46 IDNA, and institution normalization (REM-D-01).
 */
final class DomainCorroborationNormalizer
{
    private const MULTI_LABEL_SUFFIXES = [
        'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
        'co.jp', 'or.jp', 'ne.jp', 'co.nz', 'org.nz', 'gc.ca', 'com.br', 'com.cn', 'co.in', 'co.za',
    ];
    private const CORP_NOISE = ['inc', 'inc.', 'ltd', 'ltd.', 'llc', 'corp', 'corporation', 'foundation', 'org', 'gmbh', 'sa'];

    public function extractEffectiveDomain(string $urlOrHost): string
    {
        $raw = trim($urlOrHost);
        if ($raw === '') { return ''; }
        $host = str_contains($raw, '://') ? (string)parse_url($raw, PHP_URL_HOST) : $raw;
        $host = trim($host, "[] \t\n\r.");
        if ($host === '') { return ''; }
        if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7e]/', $host) === 1) {
            $ascii = @idn_to_ascii($host, IDNA_DEFAULT, defined('INTL_IDNA_VARIANT_UTS46') ? INTL_IDNA_VARIANT_UTS46 : 0);
            if (!is_string($ascii) || $ascii === '') { return ''; }
            $host = $ascii;
        }
        $lower = strtolower($host);
        if (filter_var($lower, FILTER_VALIDATE_IP) !== false) { return $lower; }
        $labels = explode('.', $lower);
        $cnt = count($labels);
        if ($cnt <= 2) { return $lower; }
        $lastTwo = $labels[$cnt - 2] . '.' . $labels[$cnt - 1];
        if (in_array($lastTwo, self::MULTI_LABEL_SUFFIXES, true) && $cnt >= 3) {
            return $labels[$cnt - 3] . '.' . $lastTwo;
        }
        return $lastTwo;
    }

    public function normalizeInstitution(string $name): string
    {
        $clean = preg_replace('/[^\p{L}\p{N}\s]+/u', ' ', mb_strtolower(trim($name), 'UTF-8')) ?? '';
        $parts = array_values(array_filter(explode(' ', $clean), static fn (string $p): bool => $p !== '' && !in_array($p, self::CORP_NOISE, true)));
        return implode(' ', $parts);
    }

    /** @param array<int, mixed> $sources */
    public function countIndependentSources(array $sources): int
    {
        $seenDomains = [];
        $seenInstitutions = [];
        $independent = 0;

        foreach ($sources as $src) {
            $id = is_string($src) ? trim($src) : (string)($src['source_id'] ?? $src->sourceId ?? '');
            $url = is_array($src) ? (string)($src['canonical_url'] ?? $src['url'] ?? '') : (is_object($src) ? (string)($src->canonicalUrl ?? '') : (str_contains($id, '://') ? $id : ''));
            $inst = is_array($src) ? (string)($src['institution_name'] ?? $src['owner']['institution_name'] ?? '') : (is_object($src) && isset($src->owner['institution_name']) ? (string)$src->owner['institution_name'] : '');

            $dom = $this->extractEffectiveDomain($url !== '' ? $url : (str_contains($id, '.') ? $id : ''));
            $normInst = $inst !== '' ? $this->normalizeInstitution($inst) : '';

            if ($dom !== '' && isset($seenDomains[$dom])) { continue; }
            if ($normInst !== '' && isset($seenInstitutions[$normInst])) { continue; }
            if ($dom === '' && $normInst === '') {
                $key = strtolower($id);
                if ($key === '' || isset($seenDomains[$key])) { continue; }
                $seenDomains[$key] = true;
            }
            if ($dom !== '') { $seenDomains[$dom] = true; }
            if ($normInst !== '') { $seenInstitutions[$normInst] = true; }
            $independent++;
        }
        return $independent;
    }
}
