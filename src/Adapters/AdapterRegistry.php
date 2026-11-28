<?php

declare(strict_types=1);

namespace UniversalAgentOS\Adapters;

use UniversalAgentOS\Contracts\AdapterInterface;
use UniversalAgentOS\Contracts\Adapters\AgentContextLoaderInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\Exceptions\AdapterException;
use UniversalAgentOS\Runtime\PromptBuilder;

/**
 * Registry instantiating and indexing platform adapters with mandatory non-null security dependencies (REM-H-01).
 */
class AdapterRegistry
{
    /** @var array<string, AdapterInterface> */
    private array $adapters = [];

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly ToolGatewayInterface $toolGateway,
        private readonly AgentContextLoaderInterface $contextLoader,
        private readonly ?PromptBuilder $promptBuilder = null
    ) {
        $this->registerBuiltInAdapters();
    }

    public function register(AdapterInterface $adapter): void
    {
        $this->adapters[$adapter->getAdapterId()] = $adapter;
    }

    public function get(string $adapterId): AdapterInterface
    {
        if (!isset($this->adapters[$adapterId])) {
            throw new AdapterException("Unknown adapter identifier: '{$adapterId}'. Available: " . implode(', ', array_keys($this->adapters)));
        }
        return $this->adapters[$adapterId];
    }

    public function has(string $adapterId): bool { return isset($this->adapters[$adapterId]); }

    /** @return array<string, AdapterInterface> */
    public function all(): array { return $this->adapters; }

    private function registerBuiltInAdapters(): void
    {
        foreach ([
            CliAdapter::class, AntigravityAdapter::class, CursorAdapter::class,
            WindsurfAdapter::class, VsCodeAdapter::class, ClineAdapter::class, JetBrainsAdapter::class,
        ] as $cls) {
            $this->register(new $cls($this->pathResolver, $this->toolGateway, $this->contextLoader, $this->promptBuilder));
        }
    }
}
