<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

readonly class M2mKeyring
{
    /**
     * @param array<string, M2mHmacKeySlot> $slots
     * @param array<int, string> $compromisedKids
     */
    public function __construct(
        public string $channel,
        public string $projectHash,
        public string $projectSha256,
        public string $activeKid,
        public ?string $previousKid,
        public array $compromisedKids,
        public array $slots
    ) {
    }

    public function getActiveSlot(): ?M2mHmacKeySlot
    {
        return $this->slots[$this->activeKid] ?? null;
    }

    public function findVerifiableSlot(string $kid, int $nowUtc): ?M2mHmacKeySlot
    {
        if (in_array($kid, $this->compromisedKids, true)) {
            return null;
        }
        if ($kid !== $this->activeKid && $kid !== $this->previousKid) {
            return null;
        }
        $slot = $this->slots[$kid] ?? null;
        if ($slot === null || !$slot->isUsableAt($nowUtc)) {
            return null;
        }
        return $slot;
    }
}
