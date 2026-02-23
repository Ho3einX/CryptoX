<?php
declare(strict_types=1);

namespace CryptoX\Core;

final class Hash
{
    private const BLOCK_SIZE = 64;

    // Arbitrary IV constants for this educational hash (not SHA-family constants).
    private const INITIAL_STATE = [
        0x13579BDF,
        0x2468ACE0,
        0xF1E2D3C4,
        0x10213243,
        0x89ABCDEF,
        0x76543210,
        0x55AA55AA,
        0x0F1E2D3C,
    ];

    public static function digest(string $message, int $rounds = 72): string
    {
        if ($rounds < 8) {
            $rounds = 8;
        }

        $state = self::INITIAL_STATE;
        $padded = self::pad($message);
        $blocks = intdiv(strlen($padded), self::BLOCK_SIZE);

        for ($blockIndex = 0; $blockIndex < $blocks; $blockIndex++) {
            $offset = $blockIndex * self::BLOCK_SIZE;
            $block = substr($padded, $offset, self::BLOCK_SIZE);
            $words = self::blockToWords($block);
            self::compress($state, $words, $blockIndex, $rounds);
        }

        $hex = '';
        foreach ($state as $word) {
            $hex .= self::wordToHex($word);
        }

        return $hex;
    }

    private static function pad(string $message): string
    {
        $bitLength = strlen($message) * 8;
        $padded = $message . chr(0x80);

        while (((strlen($padded) + 8) % self::BLOCK_SIZE) !== 0) {
            $padded .= chr(0x00);
        }

        for ($i = 0; $i < 8; $i++) {
            $padded .= chr(($bitLength >> ($i * 8)) & 0xFF);
        }

        return $padded;
    }

    private static function blockToWords(string $block): array
    {
        $words = [];
        for ($i = 0; $i < 16; $i++) {
            $base = $i * 4;
            $word = ord($block[$base])
                | (ord($block[$base + 1]) << 8)
                | (ord($block[$base + 2]) << 16)
                | (ord($block[$base + 3]) << 24);

            $words[$i] = self::u32($word);
        }

        return $words;
    }

    private static function compress(array &$state, array &$words, int $blockIndex, int $rounds): void
    {
        for ($round = 0; $round < $rounds; $round++) {
            for ($i = 0; $i < 16; $i++) {
                $a = $i % 8;
                $b = ($a + 1) % 8;
                $c = ($a + 3) % 8;

                $w = $words[($i + $round) % 16];
                $saltedRound = self::u32(($round + 1) * 0x9E3779B1);

                // Core mix: shift/rotate/XOR + modular arithmetic over 32-bit words.
                $mix = self::u32(
                    $w
                    ^ $saltedRound
                    ^ self::rotl32($state[$b], (($round + $i) % 31) + 1)
                );

                $state[$a] = self::rotl32(
                    self::u32(
                        $state[$a]
                        + $mix
                        + (($state[$c] >> (($i % 5) + 1)) & 0xFFFFFFFF)
                    ),
                    (($w + $round + $i) % 29) + 3
                );

                $state[$b] = self::u32(
                    $state[$b]
                    ^ self::rotl32($state[$a], (($round + $i) % 13) + 1)
                    ^ self::u32($w * 33)
                );

                $words[$i] = self::u32($words[$i] + $state[$a] + $round + $i);
            }

            $rotation = ($round % 15) + 1;
            for ($i = 0; $i < 16; $i++) {
                $words[$i] = self::rotl32(
                    self::u32($words[$i] ^ $state[$i % 8]),
                    $rotation
                );
            }
        }

        for ($i = 0; $i < 8; $i++) {
            $state[$i] = self::u32(
                $state[$i]
                + $words[$i]
                + (($blockIndex + 1) * (0x01010101 + $i))
            );
        }
    }

    private static function rotl32(int $value, int $shift): int
    {
        $shift &= 31;
        $value = self::u32($value);

        if ($shift === 0) {
            return $value;
        }

        return self::u32((($value << $shift) & 0xFFFFFFFF) | ($value >> (32 - $shift)));
    }

    private static function u32(int $value): int
    {
        return $value & 0xFFFFFFFF;
    }

    private static function wordToHex(int $word): string
    {
        $hex = dechex(self::u32($word));
        return str_pad($hex, 8, '0', STR_PAD_LEFT);
    }
}
