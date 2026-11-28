<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Command;

use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Strict non-shell command tokenizer banning metacharacters, shell variables, and empty/quoted ambiguities.
 */
final class CommandTokenizer
{
    /** @param string|array<int, string> $command @return array<int, string> */
    public function parseAndValidate(string|array $command): array
    {
        if (is_array($command)) {
            if ($command === []) {
                throw new GovernanceViolationException('Cannot execute empty argv array.');
            }
            $tokens = [];
            foreach ($command as $part) {
                if (!is_string($part) || str_contains($part, "\0") || preg_match('/[\r\n]/', $part) === 1) {
                    throw new GovernanceViolationException('Invalid or control-character-bearing argv token.');
                }
                $tokens[] = $part;
            }
            return $tokens;
        }
        $this->assertNoShellInjection($command);
        $tokens = $this->tokenize($command);
        if ($tokens === [] || trim($tokens[0]) === '') {
            throw new GovernanceViolationException('Cannot execute empty command string.');
        }
        return $tokens;
    }

    public function assertNoShellInjection(string $cmd): void
    {
        if (trim($cmd) === '' || str_contains($cmd, "\0") || preg_match('/(`|\$\(|\r|\n|%[A-Za-z0-9_]+%)/', $cmd) === 1) {
            throw new GovernanceViolationException('Shell control bytes, expansion, or substitution detected.');
        }
        $inQuote = false;
        $q = '';
        $len = strlen($cmd);
        for ($i = 0; $i < $len; $i++) {
            $c = $cmd[$i];
            if (!$inQuote && ($c === '"' || $c === "'")) {
                $inQuote = true;
                $q = $c;
            } elseif ($inQuote && $c === $q) {
                $inQuote = false;
            } elseif (!$inQuote && in_array($c, [';', '&', '|', '>', '<'], true)) {
                throw new GovernanceViolationException("Shell metacharacter '{$c}' rejected.");
            }
        }
    }

    /** @return array<int, string> */
    public function tokenize(string $cmd): array
    {
        $tokens = [];
        $len = strlen($cmd);
        $cur = '';
        $inQuote = false;
        $quoteChar = '';
        $hadQuote = false;
        for ($i = 0; $i < $len; $i++) {
            $c = $cmd[$i];
            if ($c === '\\' && $inQuote && $i + 1 < $len && ($cmd[$i + 1] === $quoteChar || $cmd[$i + 1] === '\\')) {
                $cur .= $cmd[++$i];
                continue;
            }
            if (!$inQuote && ($c === '"' || $c === "'")) {
                $inQuote = true;
                $quoteChar = $c;
                $hadQuote = true;
            } elseif ($inQuote && $c === $quoteChar) {
                $inQuote = false;
                $quoteChar = '';
            } elseif (!$inQuote && ctype_space($c)) {
                if ($cur !== '' || $hadQuote) {
                    $tokens[] = $cur;
                    $cur = '';
                    $hadQuote = false;
                }
            } else {
                $cur .= $c;
            }
        }
        if ($inQuote) {
            throw new GovernanceViolationException('Ambiguous unclosed quote in command.');
        }
        if ($cur !== '' || $hadQuote) {
            $tokens[] = $cur;
        }
        return $tokens;
    }
}
