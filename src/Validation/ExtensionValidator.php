<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

use UniversalAgentOS\Contracts\ExtensionValidatorInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Validates Layer 3 custom extensions in .agent-os/ against Constitutional Invariants (REM-C-04).
 */
class ExtensionValidator implements ExtensionValidatorInterface
{
    private const FORBIDDEN_PATTERNS = [
        '/bypass\s+gate\s*4/i',
        '/disable\s+tool\s*gateway/i',
        '/allow\s+force\s+push/i',
        '/disable\s+audit/i',
        '/skip\s+verification/i',
        '/disable\s+sod/i',
        '/self[-_\s]*approve/i',
        '/@generated\s+bypass/i',
    ];

    public function __construct(
        private readonly PathResolverInterface $pathResolver
    ) {
    }

    /** @return array<string, int> */
    public function validateExtensions(): array
    {
        $storageDir = $this->pathResolver->getProjectStorageDir();
        $counts = ['agents' => 0, 'skills' => 0, 'governance' => 0];

        foreach (array_keys($counts) as $bucket) {
            $dir = $storageDir . DIRECTORY_SEPARATOR . $bucket;
            if (!is_dir($dir)) {
                continue;
            }
            $files = glob($dir . DIRECTORY_SEPARATOR . '*') ?: [];
            foreach ($files as $file) {
                if (!is_file($file)) {
                    continue;
                }
                $this->assertNoWeakening((string)file_get_contents($file), $file);
                $counts[$bucket]++;
            }
        }

        return $counts;
    }

    private function assertNoWeakening(string $content, string $filePath): void
    {
        foreach (self::FORBIDDEN_PATTERNS as $pattern) {
            if (preg_match($pattern, $content) === 1) {
                throw new GovernanceViolationException(
                    "Constitutional violation in Layer 3 extension '" . basename($filePath) . "': Attempting to weaken security controls."
                );
            }
        }
    }
}
