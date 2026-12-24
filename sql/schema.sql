-- Kavach — Hybrid Encrypted File Vault — MySQL 8.0 Schema
-- The server also creates this database and all tables automatically on startup.

CREATE DATABASE IF NOT EXISTS `secure_file_vault`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `secure_file_vault`;

CREATE TABLE IF NOT EXISTS `users` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `username` VARCHAR(64) NOT NULL,
  `display_username` VARCHAR(64) NOT NULL,
  `role` ENUM('user', 'admin') NOT NULL DEFAULT 'user',
  `status` ENUM('active', 'suspended') NOT NULL DEFAULT 'active',
  `kdf_name` VARCHAR(32) NOT NULL DEFAULT 'scrypt',
  `kdf_salt` VARBINARY(64) NOT NULL,
  `kdf_n` INT UNSIGNED NOT NULL,
  `kdf_r` INT UNSIGNED NOT NULL,
  `kdf_p` INT UNSIGNED NOT NULL,
  `rsa_public_pem` BLOB NOT NULL,
  `rsa_priv_nonce` VARBINARY(32) NOT NULL,
  `rsa_priv_ct` MEDIUMBLOB NOT NULL,
  `ed_public_pem` BLOB NOT NULL,
  `ed_priv_nonce` VARBINARY(32) NOT NULL,
  `ed_priv_ct` BLOB NOT NULL,
  `created_at` DATETIME NOT NULL,
  `password_changed_at` DATETIME NOT NULL,
  `last_login_at` DATETIME NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_users_username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `files` (
  `file_id` CHAR(32) NOT NULL,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `version` VARCHAR(16) NOT NULL DEFAULT '1',
  `blob_filename` VARCHAR(64) NOT NULL,
  `cipher_size` BIGINT UNSIGNED NOT NULL,
  `cipher_sha256` BINARY(32) NOT NULL,
  `content_nonce` VARBINARY(16) NOT NULL,
  `meta_nonce` VARBINARY(16) NOT NULL,
  `meta_ciphertext` BLOB NOT NULL,
  `wrapped_key` BLOB NOT NULL,
  `signature` BINARY(64) NOT NULL,
  `created_at` VARCHAR(32) NOT NULL,
  PRIMARY KEY (`file_id`),
  KEY `idx_files_user_created` (`user_id`, `created_at`),
  CONSTRAINT `fk_files_user`
    FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `file_blobs` (
  `file_id` CHAR(32) NOT NULL,
  `ciphertext` LONGBLOB NOT NULL,
  PRIMARY KEY (`file_id`),
  CONSTRAINT `fk_file_blobs_file`
    FOREIGN KEY (`file_id`) REFERENCES `files` (`file_id`)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `login_attempts` (
  `attempt_key` VARCHAR(160) NOT NULL,
  `username` VARCHAR(64) NOT NULL,
  `client_ip` VARCHAR(64) NOT NULL,
  `failed_count` INT UNSIGNED NOT NULL DEFAULT 0,
  `first_failed_at` DOUBLE NOT NULL,
  `locked_until` DOUBLE NOT NULL DEFAULT 0,
  PRIMARY KEY (`attempt_key`),
  KEY `idx_login_attempts_locked` (`locked_until`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `audit_logs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `actor_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `actor_username` VARCHAR(64) NULL DEFAULT NULL,
  `event_type` VARCHAR(48) NOT NULL,
  `category` ENUM('account', 'file', 'security', 'admin') NOT NULL DEFAULT 'security',
  `severity` ENUM('info', 'success', 'warning', 'danger') NOT NULL DEFAULT 'info',
  `summary` VARCHAR(255) NOT NULL,
  `client_ip` VARCHAR(64) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_audit_created` (`created_at`),
  KEY `idx_audit_category` (`category`),
  CONSTRAINT `fk_audit_actor`
    FOREIGN KEY (`actor_user_id`) REFERENCES `users` (`id`)
    ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
