<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Runtime\Handoff;

use UniversalAgentOS\DTO\CapabilitySet;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Runtime\Handoff\CapabilityAttenuator;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies monotonic capability attenuation and privilege escalation rejections (REM-B-04).
 */
final class CapabilityAttenuatorTest
{
    public static function run(): void
    {
        $att = new CapabilityAttenuator();
        $parent = new CapabilitySet(1, ['read', 'test'], ['src/Domain'], ['docs-mcp'], false);
        $target = new CapabilitySet(2, ['read', 'write', 'test'], ['src/Domain', 'src/Security'], ['docs-mcp'], true);
        $req = new CapabilitySet(2, ['read', 'test'], ['src/Domain/Entity'], ['docs-mcp'], false);

        $eff = $att->attenuate($parent, $target, $req);
        Assert::assertEquals(['read', 'test'], $eff->actions, 'Intersection preserves only read & test');
        Assert::assertEquals(['src/Domain/Entity'], $eff->writablePrefixes, 'Narrower subdirectory prefix permitted');
        Assert::assertEquals(2, $eff->maxAuthorityTier, 'Restrictive tier max(1, 2, 2) preserved');
        Assert::assertFalse($eff->canIssueGateActions, 'Gate privilege never granted if parent lacks it');

        Assert::assertThrows(
            AuthorizationDeniedException::class,
            static fn () => $att->attenuate($parent, $target, new CapabilitySet(2, ['read', 'write'])),
            'Requesting write absent from parent raises CAPABILITY_ESCALATION_DENIED'
        );
        Assert::assertThrows(
            AuthorizationDeniedException::class,
            static fn () => $att->attenuate($parent, $target, new CapabilitySet(2, ['read'], ['config/'])),
            'Requesting writable prefix outside parent scope raises CAPABILITY_ESCALATION_DENIED'
        );
        Assert::assertThrows(
            AuthorizationDeniedException::class,
            static fn () => $att->attenuate(new CapabilitySet(2, ['read']), $target, new CapabilitySet(1, ['read'])),
            'Requesting stronger authority tier (1 < parent 2) raises CAPABILITY_ESCALATION_DENIED'
        );
    }
}
