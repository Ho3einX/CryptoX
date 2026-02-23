<?php
declare(strict_types=1);

namespace CryptoX\Core;

final class KeyDerivation
{
    public static function generateSalt(int $bytes = 16): string
    {
        return Utils::toHex(Utils::pseudoRandomBytes($bytes));
    }

    public static function derivePasswordHash(string $password, string $saltHex, int $rounds = 900): string
    {
        if ($rounds < 1) {
            $rounds = 1;
        }

        $digest = Hash::digest($saltHex . '|' . $password . '|auth-seed');

        for ($i = 0; $i < $rounds; $i++) {
            $mix = $digest . '|' . $saltHex . '|' . $i . '|' . strrev($digest);
            $digest = Hash::digest($mix, 56 + ($i % 20));
        }

        return $digest;
    }

    public static function verifyPassword(
        string $password,
        string $saltHex,
        string $storedHash,
        int $rounds
    ): bool {
        $computed = self::derivePasswordHash($password, $saltHex, $rounds);
        return Utils::secureCompare($storedHash, $computed);
    }

    public static function deriveEncryptionKey(
        string $password,
        string $saltHex,
        string $context = 'vault-message-key',
        int $length = 32,
        int $rounds = 260
    ): string {
        if ($length < 1) {
            throw new \InvalidArgumentException('Key length must be positive.');
        }

        if ($rounds < 1) {
            $rounds = 1;
        }

        $seed = $password . '|' . $saltHex . '|' . $context;
        $output = '';
        $counter = 0;

        while (strlen($output) < $length) {
            $digest = Hash::digest($seed . '|block|' . $counter);

            for ($i = 0; $i < $rounds; $i++) {
                $digest = Hash::digest($digest . '|' . $seed . '|' . $i, 40 + ($i % 24));
            }

            $output .= Utils::fromHex($digest);
            $seed = $digest . '|' . $seed . '|' . $counter;
            $counter++;
        }

        return substr($output, 0, $length);
    }
}
