<?php
declare(strict_types=1);

spl_autoload_register(function (string $class): void {
    $prefix = 'CryptoX\\';
    $prefixLength = strlen($prefix);

    if (strncmp($class, $prefix, $prefixLength) !== 0) {
        return;
    }

    $relative = substr($class, $prefixLength);
    $segments = explode('\\', $relative);

    if (count($segments) === 0) {
        return;
    }

    $segments[0] = strtolower($segments[0]);
    $primaryPath = __DIR__ . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $segments) . '.php';

    if (is_file($primaryPath)) {
        require_once $primaryPath;
        return;
    }

    $segments[count($segments) - 1] = strtolower($segments[count($segments) - 1]);
    $fallbackPath = __DIR__ . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $segments) . '.php';

    if (is_file($fallbackPath)) {
        require_once $fallbackPath;
    }
});

\CryptoX\Core\Utils::startSecureSession();

if (!function_exists('e')) {
    function e(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}

if (!function_exists('redirect')) {
    function redirect(string $path): void
    {
        header('Location: ' . $path);
        exit;
    }
}
