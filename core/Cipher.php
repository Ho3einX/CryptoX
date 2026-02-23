<?php
declare(strict_types=1);

namespace CryptoX\Core;

final class Cipher
{
    private const BLOCK_SIZE = 16;
    private const ROUNDS = 6;

    public function encrypt(string $plaintext, string $key, ?string $iv = null): array
    {
        $keyBytes = self::stringToBytes($key);
        if (count($keyBytes) === 0) {
            throw new \InvalidArgumentException('Encryption key must not be empty.');
        }

        $iv = $iv ?? Utils::pseudoRandomBytes(self::BLOCK_SIZE);
        if (strlen($iv) !== self::BLOCK_SIZE) {
            throw new \InvalidArgumentException('IV must be exactly 16 bytes.');
        }

        $padded = $this->applyPadding($plaintext);
        $blocks = str_split($padded, self::BLOCK_SIZE);

        $previous = self::stringToBytes($iv);
        $ciphertext = '';

        foreach ($blocks as $blockIndex => $block) {
            $plainBlock = self::stringToBytes($block);
            $xored = $this->xorBlocks($plainBlock, $previous);
            $encryptedBlock = $this->encryptBlock($xored, $keyBytes, $blockIndex);
            $ciphertext .= self::bytesToString($encryptedBlock);
            $previous = $encryptedBlock;
        }

        return [
            'iv' => Utils::toHex($iv),
            'ciphertext' => Utils::toHex($ciphertext),
        ];
    }

    public function decrypt(string $ciphertextHex, string $key, string $ivHex): string
    {
        $keyBytes = self::stringToBytes($key);
        if (count($keyBytes) === 0) {
            throw new \InvalidArgumentException('Decryption key must not be empty.');
        }

        $ciphertext = Utils::fromHex($ciphertextHex);
        $iv = Utils::fromHex($ivHex);

        if (strlen($iv) !== self::BLOCK_SIZE) {
            throw new \RuntimeException('Stored IV has invalid size.');
        }

        if ($ciphertext === '' || (strlen($ciphertext) % self::BLOCK_SIZE) !== 0) {
            throw new \RuntimeException('Ciphertext length is invalid.');
        }

        $blocks = str_split($ciphertext, self::BLOCK_SIZE);
        $previous = self::stringToBytes($iv);
        $plaintext = '';

        foreach ($blocks as $blockIndex => $block) {
            $cipherBlock = self::stringToBytes($block);
            $decryptedBlock = $this->decryptBlock($cipherBlock, $keyBytes, $blockIndex);
            $plainBlock = $this->xorBlocks($decryptedBlock, $previous);
            $plaintext .= self::bytesToString($plainBlock);
            $previous = $cipherBlock;
        }

        return $this->removePadding($plaintext);
    }

    private function encryptBlock(array $block, array $keyBytes, int $blockIndex): array
    {
        $state = $block;
        $keyLength = count($keyBytes);

        for ($round = 0; $round < self::ROUNDS; $round++) {
            for ($i = 0; $i < self::BLOCK_SIZE; $i++) {
                $k1 = $keyBytes[($i + $round + $blockIndex) % $keyLength];
                $k2 = $keyBytes[(($i * 5) + $round + $blockIndex) % $keyLength];

                // Vigenere-style shift driven by key + round + byte position.
                $shift = ($k1 + $round + $i + $blockIndex) & 0xFF;
                $value = ($state[$i] + $shift) & 0xFF;

                // XOR step injects another subkey stream.
                $value ^= ($k2 ^ (($round * 29 + $i * 11 + $blockIndex) & 0xFF));

                // Bitwise diffusion via rotate + nibble swap.
                $value = self::rotl8($value, (($k1 ^ $k2) % 7) + 1);
                $value = self::swapNibbles($value);

                $state[$i] = $value & 0xFF;
            }

            $state = $this->permute($state, $round, $blockIndex);
            $state = $this->forwardMix($state, $round, $blockIndex, $keyBytes);
        }

        return $state;
    }

    private function decryptBlock(array $block, array $keyBytes, int $blockIndex): array
    {
        $state = $block;
        $keyLength = count($keyBytes);

        for ($round = self::ROUNDS - 1; $round >= 0; $round--) {
            $state = $this->reverseMix($state, $round, $blockIndex, $keyBytes);
            $state = $this->inversePermute($state, $round, $blockIndex);

            for ($i = 0; $i < self::BLOCK_SIZE; $i++) {
                $k1 = $keyBytes[($i + $round + $blockIndex) % $keyLength];
                $k2 = $keyBytes[(($i * 5) + $round + $blockIndex) % $keyLength];

                $value = self::swapNibbles($state[$i]);
                $value = self::rotr8($value, (($k1 ^ $k2) % 7) + 1);
                $value ^= ($k2 ^ (($round * 29 + $i * 11 + $blockIndex) & 0xFF));

                $shift = ($k1 + $round + $i + $blockIndex) & 0xFF;
                $value = ($value - $shift) & 0xFF;

                $state[$i] = $value;
            }
        }

        return $state;
    }

    private function permute(array $state, int $round, int $blockIndex): array
    {
        $output = array_fill(0, self::BLOCK_SIZE, 0);

        for ($i = 0; $i < self::BLOCK_SIZE; $i++) {
            // Multiplication by 5 is invertible mod 16 (gcd(5,16)=1).
            $target = ($i * 5 + $round + $blockIndex + 1) % self::BLOCK_SIZE;
            $output[$target] = $state[$i];
        }

        return $output;
    }

    private function inversePermute(array $state, int $round, int $blockIndex): array
    {
        $output = array_fill(0, self::BLOCK_SIZE, 0);

        for ($i = 0; $i < self::BLOCK_SIZE; $i++) {
            $target = ($i * 5 + $round + $blockIndex + 1) % self::BLOCK_SIZE;
            $output[$i] = $state[$target];
        }

        return $output;
    }

    private function forwardMix(array $state, int $round, int $blockIndex, array $keyBytes): array
    {
        $keyLength = count($keyBytes);
        $seed = ($round * 53 + $blockIndex * 31 + $keyBytes[$round % $keyLength]) & 0xFF;

        for ($i = 0; $i < self::BLOCK_SIZE; $i++) {
            $previous = $i === 0 ? $seed : $state[$i - 1];
            $state[$i] = ($state[$i] ^ $previous) & 0xFF;
        }

        return $state;
    }

    private function reverseMix(array $state, int $round, int $blockIndex, array $keyBytes): array
    {
        $keyLength = count($keyBytes);
        $seed = ($round * 53 + $blockIndex * 31 + $keyBytes[$round % $keyLength]) & 0xFF;
        $output = array_fill(0, self::BLOCK_SIZE, 0);

        for ($i = 0; $i < self::BLOCK_SIZE; $i++) {
            $previous = $i === 0 ? $seed : $state[$i - 1];
            $output[$i] = ($state[$i] ^ $previous) & 0xFF;
        }

        return $output;
    }

    private function xorBlocks(array $left, array $right): array
    {
        $output = [];
        for ($i = 0; $i < self::BLOCK_SIZE; $i++) {
            $output[$i] = ($left[$i] ^ $right[$i]) & 0xFF;
        }

        return $output;
    }

    private function applyPadding(string $plaintext): string
    {
        $paddingLength = self::BLOCK_SIZE - (strlen($plaintext) % self::BLOCK_SIZE);
        if ($paddingLength === 0) {
            $paddingLength = self::BLOCK_SIZE;
        }

        return $plaintext . str_repeat(chr($paddingLength), $paddingLength);
    }

    private function removePadding(string $plaintext): string
    {
        $length = strlen($plaintext);

        if ($length === 0 || ($length % self::BLOCK_SIZE) !== 0) {
            throw new \RuntimeException('Invalid padded plaintext length.');
        }

        $paddingLength = ord($plaintext[$length - 1]);

        if ($paddingLength < 1 || $paddingLength > self::BLOCK_SIZE) {
            throw new \RuntimeException('Invalid padding marker.');
        }

        for ($i = 0; $i < $paddingLength; $i++) {
            if (ord($plaintext[$length - 1 - $i]) !== $paddingLength) {
                throw new \RuntimeException('Invalid padding bytes.');
            }
        }

        return substr($plaintext, 0, $length - $paddingLength);
    }

    private static function rotl8(int $value, int $shift): int
    {
        $shift &= 7;
        $value &= 0xFF;

        if ($shift === 0) {
            return $value;
        }

        return ((($value << $shift) & 0xFF) | ($value >> (8 - $shift))) & 0xFF;
    }

    private static function rotr8(int $value, int $shift): int
    {
        $shift &= 7;
        $value &= 0xFF;

        if ($shift === 0) {
            return $value;
        }

        return (($value >> $shift) | (($value << (8 - $shift)) & 0xFF)) & 0xFF;
    }

    private static function swapNibbles(int $value): int
    {
        $value &= 0xFF;
        return ((($value & 0x0F) << 4) | (($value & 0xF0) >> 4)) & 0xFF;
    }

    private static function stringToBytes(string $value): array
    {
        $bytes = [];
        $length = strlen($value);

        for ($i = 0; $i < $length; $i++) {
            $bytes[] = ord($value[$i]) & 0xFF;
        }

        return $bytes;
    }

    private static function bytesToString(array $bytes): string
    {
        $output = '';
        $length = count($bytes);

        for ($i = 0; $i < $length; $i++) {
            $output .= chr($bytes[$i] & 0xFF);
        }

        return $output;
    }
}
