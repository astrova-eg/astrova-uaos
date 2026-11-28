<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Keys;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Security\InternalHmacKeyProviderInterface;
use UniversalAgentOS\DTO\M2mHmacKeySlot;
use UniversalAgentOS\DTO\M2mKeyring;
use UniversalAgentOS\Exceptions\KeyConfigurationException;
use UniversalAgentOS\Security\Canonical\PlatformGuard;

/**
 * Loads machine-isolated M2M_INTEGRITY IPC HMAC keyrings from ProgramData\UAOS\projects\<projhash>\secrets\ipc\.
 */
final class M2mHmacKeyProvider implements InternalHmacKeyProviderInterface
{
    private const CHANNEL_ROLES = [
        'dev-to-runner' => ['uaos_dev_submitter', 'uaos_cli', 'uaos_admin', 'uaos_runner'],
        'runner-to-audit' => ['uaos_runner', 'uaos_audit', 'uaos_admin'],
    ];

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly ?string $overrideIpcSecretsDir = null
    ) {
        PlatformGuard::assert64BitAndExtensions();
    }

    public function getKeyring(string $channel): M2mKeyring
    {
        if (!isset(self::CHANNEL_ROLES[$channel])) {
            throw new KeyConfigurationException("Unsupported M2M IPC channel '{$channel}'.");
        }
        $ipcDir = $this->overrideIpcSecretsDir
            ?? ($this->pathResolver->getProgramDataProjectDir() . DIRECTORY_SEPARATOR . 'secrets' . DIRECTORY_SEPARATOR . 'ipc');
        $normIpc = strtolower(str_replace('\\', '/', $ipcDir));
        if (str_contains($normIpc, '/.agent-os/') || str_contains($normIpc, '/.secrets/public')) {
            throw new KeyConfigurationException(
                'M2M_INTEGRITY keyrings must never reside inside workspace .agent-os/ or .secrets/public/.',
                KeyConfigurationException::CODE_INVALID_PURPOSE
            );
        }
        $keyFile = $ipcDir . DIRECTORY_SEPARATOR . "m2m-{$channel}.key";
        if (!is_file($keyFile)) {
            throw new KeyConfigurationException(
                "Missing M2M IPC keyring file: {$keyFile}",
                KeyConfigurationException::CODE_KEY_NOT_FOUND
            );
        }
        $raw = file_get_contents($keyFile);
        $data = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($data)) {
            throw new KeyConfigurationException("Malformed M2M keyring JSON in {$keyFile}.");
        }
        return $this->parseKeyring($data, $channel);
    }

    public function loadForRole(string $role, string $channel): M2mKeyring
    {
        if (!isset(self::CHANNEL_ROLES[$channel]) || !in_array($role, self::CHANNEL_ROLES[$channel], true)) {
            throw new KeyConfigurationException(
                "Role '{$role}' is unauthorized to read M2M channel '{$channel}'.",
                KeyConfigurationException::CODE_INVALID_PURPOSE
            );
        }
        return $this->getKeyring($channel);
    }

    /**
     * @param array<string, mixed> $data
     */
    private function parseKeyring(array $data, string $channel): M2mKeyring
    {
        $purpose = (string)($data['purpose'] ?? '');
        $projHash = (string)($data['project_hash'] ?? '');
        $projSha = (string)($data['project_sha256'] ?? '');
        if ($purpose !== 'M2M_INTEGRITY') {
            throw new KeyConfigurationException('M2M keyring must declare purpose=M2M_INTEGRITY.', KeyConfigurationException::CODE_INVALID_PURPOSE);
        }
        if ($projHash !== $this->pathResolver->getProjectHash() || !hash_equals($this->pathResolver->getProjectSha256(), $projSha)) {
            throw new KeyConfigurationException('M2M keyring project_hash/project_sha256 mismatch.');
        }
        $activeKid = (string)($data['active_kid'] ?? '');
        $prevKid = isset($data['previous_kid']) && is_string($data['previous_kid']) && $data['previous_kid'] !== '' ? $data['previous_kid'] : null;
        $compromised = array_values(array_map('strval', (array)($data['compromised_kids'] ?? [])));

        if ($activeKid === '' || in_array($activeKid, $compromised, true)) {
            throw new KeyConfigurationException('M2M active_kid missing or marked compromised.', KeyConfigurationException::CODE_KEY_COMPROMISED);
        }
        if ($prevKid !== null && in_array($prevKid, $compromised, true)) {
            throw new KeyConfigurationException(
                'Compromised previous_kid still active in keyring; zero-grace compromise purge violated.',
                KeyConfigurationException::CODE_KEY_COMPROMISED
            );
        }
        $slots = $this->parseSlots((array)($data['keys'] ?? []), $channel, $projHash, $projSha);
        if (!isset($slots[$activeKid]) || $slots[$activeKid]->state !== M2mHmacKeySlot::STATE_ACTIVE) {
            throw new KeyConfigurationException("Active slot '{$activeKid}' missing or not ACTIVE.");
        }
        return new M2mKeyring($channel, $projHash, $projSha, $activeKid, $prevKid, $compromised, $slots);
    }

    /**
     * @param array<int|string, mixed> $rawSlots
     * @return array<string, M2mHmacKeySlot>
     */
    private function parseSlots(array $rawSlots, string $channel, string $projHash, string $projSha): array
    {
        $slots = [];
        foreach ($rawSlots as $entry) {
            if (!is_array($entry)) {
                throw new KeyConfigurationException('Invalid key slot in M2M keyring.');
            }
            $kid = (string)($entry['kid'] ?? '');
            $secret = base64_decode((string)($entry['secret_b64'] ?? ''), true);
            $state = (string)($entry['state'] ?? '');
            if ($kid === '' || !is_string($secret) || strlen($secret) < 32) {
                throw new KeyConfigurationException("Invalid M2M slot '{$kid}': secret must be >= 32 bytes.");
            }
            if ((string)($entry['purpose'] ?? '') !== 'M2M_INTEGRITY' || (string)($entry['channel'] ?? '') !== $channel) {
                throw new KeyConfigurationException("M2M slot '{$kid}' purpose/channel mismatch.");
            }
            $slots[$kid] = new M2mHmacKeySlot(
                $kid, $secret, 'M2M_INTEGRITY', $channel, $projHash, $projSha,
                $state, (int)($entry['valid_from_utc'] ?? 0), (int)($entry['valid_until_utc'] ?? 0)
            );
        }
        return $slots;
    }
}
