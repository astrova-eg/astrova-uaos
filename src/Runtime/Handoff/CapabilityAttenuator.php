<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Handoff;

use UniversalAgentOS\DTO\CapabilitySet;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;

/**
 * Computes strict monotonic capability intersections for inter-agent delegation (REM-B-04).
 */
final class CapabilityAttenuator
{
    public function attenuate(CapabilitySet $parent, CapabilitySet $targetCeiling, CapabilitySet $requested): CapabilitySet
    {
        if ($parent->maxAuthorityTier > 0 && $requested->maxAuthorityTier > 0 && $requested->maxAuthorityTier < $parent->maxAuthorityTier) {
            throw new AuthorizationDeniedException(
                "Requested authority tier {$requested->maxAuthorityTier} exceeds parent tier {$parent->maxAuthorityTier} [CAPABILITY_ESCALATION_DENIED]."
            );
        }
        if ($requested->canIssueGateActions && !$parent->canIssueGateActions) {
            throw new AuthorizationDeniedException('Child cannot request gate issuance absent from parent grant [CAPABILITY_ESCALATION_DENIED].');
        }
        foreach ($requested->actions as $act) {
            if (!in_array($act, $parent->actions, true)) {
                throw new AuthorizationDeniedException("Requested action '{$act}' absent from parent grant [CAPABILITY_ESCALATION_DENIED].");
            }
        }
        foreach ($requested->allowedMcpServers as $srv) {
            if (!in_array($srv, $parent->allowedMcpServers, true)) {
                throw new AuthorizationDeniedException("Requested MCP server '{$srv}' absent from parent grant [CAPABILITY_ESCALATION_DENIED].");
            }
        }
        foreach ($requested->writablePrefixes as $reqPrefix) {
            if (!$this->isPrefixAllowedBy($reqPrefix, $parent->writablePrefixes)) {
                throw new AuthorizationDeniedException("Requested writable prefix '{$reqPrefix}' exceeds parent scope [CAPABILITY_ESCALATION_DENIED].");
            }
        }

        $effectiveTier = max($parent->maxAuthorityTier, $targetCeiling->maxAuthorityTier, $requested->maxAuthorityTier);
        $actions = array_values(array_intersect($requested->actions, $parent->actions, $targetCeiling->actions));
        $mcp = array_values(array_intersect($requested->allowedMcpServers, $parent->allowedMcpServers, $targetCeiling->allowedMcpServers));
        $prefixes = $this->intersectPrefixes($requested->writablePrefixes, $parent->writablePrefixes, $targetCeiling->writablePrefixes);

        return new CapabilitySet(
            maxAuthorityTier: $effectiveTier,
            actions: $actions,
            writablePrefixes: $prefixes,
            allowedMcpServers: $mcp,
            canIssueGateActions: $requested->canIssueGateActions && $parent->canIssueGateActions && $targetCeiling->canIssueGateActions
        );
    }

    /** @param array<int, string> $allowed */
    private function isPrefixAllowedBy(string $candidate, array $allowed): bool
    {
        $normCand = trim(str_replace('\\', '/', $candidate), '/') . '/';
        foreach ($allowed as $a) {
            $normA = trim(str_replace('\\', '/', $a), '/');
            if ($normA === '') { continue; }
            if ($normCand === $normA . '/' || str_starts_with($normCand, $normA . '/')) { return true; }
        }
        return false;
    }

    /**
     * @param array<int, string> $requested
     * @param array<int, string> $parent
     * @param array<int, string> $ceiling
     * @return array<int, string>
     */
    private function intersectPrefixes(array $requested, array $parent, array $ceiling): array
    {
        $out = [];
        foreach ($requested as $req) {
            if ($this->isPrefixAllowedBy($req, $parent) && $this->isPrefixAllowedBy($req, $ceiling)) {
                $out[] = str_replace('\\', '/', $req);
            }
        }
        return array_values(array_unique($out));
    }
}
