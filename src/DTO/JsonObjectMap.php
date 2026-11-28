<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Explicit typed wrapper representing a JSON object map ({}) distinct from JSON list ([]).
 */
final class JsonObjectMap
{
    /** @var array<string, mixed> */
    private array $entries;

    /**
     * @param array<string, mixed> $entries
     */
    public function __construct(array $entries = [])
    {
        foreach ($entries as $key => $_) {
            if (!is_string($key)) {
                throw new \InvalidArgumentException('JsonObjectMap requires string keys.');
            }
        }
        $this->entries = $entries;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return $this->entries;
    }

    public function isEmpty(): bool
    {
        return $this->entries === [];
    }

    public function has(string $key): bool
    {
        return array_key_exists($key, $this->entries);
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return $this->entries[$key] ?? $default;
    }
}
