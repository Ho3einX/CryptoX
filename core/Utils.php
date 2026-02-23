<?php
declare(strict_types=1);

namespace CryptoX\Core;

final class Utils
{
    public static function startSecureSession(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || ((int)($_SERVER['SERVER_PORT'] ?? 0) === 443);

        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.cookie_httponly', '1');
        ini_set('session.cookie_samesite', 'Lax');

        if ($isHttps) {
            ini_set('session.cookie_secure', '1');
        }

        session_start();
    }

    public static function pseudoRandomBytes(int $length): string
    {
        if ($length < 1) {
            return '';
        }

        static $state = 0;

        if ($state === 0) {
            $seed = (int)(microtime(true) * 1000000);
            $seed ^= (int)memory_get_usage();
            $seed ^= (int)(getmypid() ?: 0);
            $seed ^= (int)(($_SERVER['REQUEST_TIME_FLOAT'] ?? microtime(true)) * 1000000);
            $state = $seed & 0xFFFFFFFF;
            mt_srand($state);
        }

        $entropy = session_id() . '|' . microtime(true) . '|' . uniqid('', true);
        if ($entropy === '') {
            $entropy = 'fallback-entropy-source';
        }

        $output = '';
        $entropyLength = strlen($entropy);

        for ($i = 0; $i < $length; $i++) {
            $char = ord($entropy[$i % $entropyLength]);

            // Xorshift + LCG-style stirring; educational PRNG only.
            $state ^= (($state << 13) & 0xFFFFFFFF);
            $state ^= (($state >> 17) & 0xFFFFFFFF);
            $state ^= (($state << 5) & 0xFFFFFFFF);
            $state = ($state + (($char + $i + mt_rand(0, 255)) * 1103515245) + 12345) & 0xFFFFFFFF;

            $output .= chr($state & 0xFF);
        }

        return $output;
    }

    public static function getCsrfToken(): string
    {
        if (empty($_SESSION['csrf_token'])) {
            $_SESSION['csrf_token'] = self::toHex(self::pseudoRandomBytes(32));
        }

        return (string)$_SESSION['csrf_token'];
    }

    public static function verifyCsrfToken(string $token): bool
    {
        $stored = (string)($_SESSION['csrf_token'] ?? '');

        return self::secureCompare($stored, $token);
    }

    public static function secureCompare(string $a, string $b): bool
    {
        $lenA = strlen($a);
        $lenB = strlen($b);
        $max = max($lenA, $lenB);
        $diff = $lenA ^ $lenB;

        for ($i = 0; $i < $max; $i++) {
            $byteA = $i < $lenA ? ord($a[$i]) : 0;
            $byteB = $i < $lenB ? ord($b[$i]) : 0;
            $diff |= $byteA ^ $byteB;
        }

        return $diff === 0;
    }

    public static function toHex(string $binary): string
    {
        $hex = '';
        $length = strlen($binary);

        for ($i = 0; $i < $length; $i++) {
            $value = dechex(ord($binary[$i]));
            if (strlen($value) === 1) {
                $value = '0' . $value;
            }
            $hex .= $value;
        }

        return $hex;
    }

    public static function fromHex(string $hex): string
    {
        $length = strlen($hex);

        if (($length % 2) !== 0) {
            throw new \InvalidArgumentException('Hex string length must be even.');
        }

        $output = '';
        for ($i = 0; $i < $length; $i += 2) {
            $high = self::hexNibbleToInt($hex[$i]);
            $low = self::hexNibbleToInt($hex[$i + 1]);
            $output .= chr((($high << 4) | $low) & 0xFF);
        }

        return $output;
    }

    private static function hexNibbleToInt(string $char): int
    {
        $code = ord($char);

        if ($code >= 48 && $code <= 57) {
            return $code - 48;
        }

        if ($code >= 65 && $code <= 70) {
            return $code - 55;
        }

        if ($code >= 97 && $code <= 102) {
            return $code - 87;
        }

        throw new \InvalidArgumentException('Invalid hex character: ' . $char);
    }
}
