<?php
declare(strict_types=1);

namespace CryptoX\Config;

use PDO;

final class Database
{
    private static ?PDO $pdo = null;

    public static function connection(): PDO
    {
        if (self::$pdo instanceof PDO) {
            return self::$pdo;
        }

        $dataDirectory = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'data';
        if (!is_dir($dataDirectory)) {
            mkdir($dataDirectory, 0700, true);
        }

        $databasePath = $dataDirectory . DIRECTORY_SEPARATOR . 'vault.sqlite';
        $pdo = new PDO('sqlite:' . $databasePath);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        $pdo->setAttribute(PDO::ATTR_EMULATE_PREPARES, false);

        self::initializeSchema($pdo);
        self::$pdo = $pdo;

        return self::$pdo;
    }

    private static function initializeSchema(PDO $pdo): void
    {
        $pdo->exec('PRAGMA foreign_keys = ON;');

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                password_rounds INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );'
        );

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                iv_hex TEXT NOT NULL,
                ciphertext_hex TEXT NOT NULL,
                tag_hex TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );'
        );

        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_messages_user_id ON messages(user_id);');
    }
}
