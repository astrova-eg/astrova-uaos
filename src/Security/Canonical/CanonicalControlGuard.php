<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Canonical;

use UniversalAgentOS\Exceptions\Gate4VerificationException;

/**
 * Rejects C0/DEL/C1 controls, ANSI CSI escapes, mid-string BOM, and Unicode Bidi spoofing characters.
 */
final class CanonicalControlGuard
{
    private const BIDI_PATTERN = '/[\x{061C}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{FEFF}]/u';
    private const CONTROL_PATTERN = '/[\x{0000}-\x{001F}\x{007F}\x{0080}-\x{009F}]/u';

    public static function assertCleanText(string $value, string $fieldName): void
    {
        if (preg_match('//u', $value) !== 1) {
            throw new Gate4VerificationException("Field '{$fieldName}' contains invalid UTF-8 bytes.");
        }

        if (preg_match(self::CONTROL_PATTERN, $value) === 1) {
            throw new Gate4VerificationException("Field '{$fieldName}' contains forbidden C0/DEL/C1 control characters.");
        }

        if (preg_match(self::BIDI_PATTERN, $value) === 1) {
            throw new Gate4VerificationException("Field '{$fieldName}' contains forbidden Unicode Bidi or BOM characters.");
        }
    }

    /**
     * @param array<int, string> $items
     */
    public static function assertCleanStringList(array $items, string $fieldName): void
    {
        foreach ($items as $idx => $item) {
            if (!is_string($item)) {
                throw new Gate4VerificationException("Field '{$fieldName}[{$idx}]' must be a string.");
            }
            self::assertCleanText($item, "{$fieldName}[{$idx}]");
        }
    }

    public static function assertPrintableAscii(string $value, string $fieldName): void
    {
        self::assertCleanText($value, $fieldName);
        if ($value === '' || preg_match('/^[\x20-\x7E]+$/', $value) !== 1) {
            throw new Gate4VerificationException("Field '{$fieldName}' must be non-empty printable US-ASCII.");
        }
    }
}
