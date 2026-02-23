<?php
declare(strict_types=1);

namespace CryptoX\Core;

final class Integrity
{
    private const BLOCK_SIZE = 64;

    public static function generateTag(string $ciphertextHex, string $ivHex, string $key): string
    {
        $data = $ivHex . '|' . $ciphertextHex;
        $normalizedKey = self::normalizeKey($key);

        $innerPad = '';
        $outerPad = '';

        for ($i = 0; $i < self::BLOCK_SIZE; $i++) {
            $byte = ord($normalizedKey[$i]);
            $innerPad .= chr(($byte ^ 0x36) & 0xFF);
            $outerPad .= chr(($byte ^ 0x5C) & 0xFF);
        }

        $innerHash = Hash::digest($innerPad . $data);
        $outerHash = Hash::digest($outerPad . Utils::fromHex($innerHash));

        return $outerHash;
    }

    public static function validateTag(
        string $ciphertextHex,
        string $ivHex,
        string $key,
        string $storedTag
    ): bool {
        $computedTag = self::generateTag($ciphertextHex, $ivHex, $key);
        return Utils::secureCompare($storedTag, $computedTag);
    }

    private static function normalizeKey(string $key): string
    {
        $normalized = $key;

        if (strlen($normalized) > self::BLOCK_SIZE) {
            $normalized = Utils::fromHex(Hash::digest($normalized));
        }

        if (strlen($normalized) < self::BLOCK_SIZE) {
            $normalized .= str_repeat(chr(0x00), self::BLOCK_SIZE - strlen($normalized));
        }

        return substr($normalized, 0, self::BLOCK_SIZE);
    }
}
