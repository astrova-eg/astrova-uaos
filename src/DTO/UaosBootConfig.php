<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Boot configuration passed to UaosRuntimeFactoryInterface when instantiating a role container.
 */
readonly class UaosBootConfig
{
    /**
     * @param array<string, mixed> $options
     */
    public function __construct(
        public string $role,
        public string $projectRoot,
        public ?string $programDataBaseDir = null,
        public bool $strictSecurity = true,
        public array $options = []
    ) {
    }
}
