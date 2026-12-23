-- =====================================================================
-- V1: users
-- Service : User / Auth
--
-- One row per registered user. Supports both login types:
--   LOCAL  : email + password (password_hash is a BCrypt hash, never plain text)
--   GOOGLE : social login via OAuth (provider_user_id = Google's user id)
--
-- After login the service issues a JWT; its subject is users.id.
-- Other services (Order) store that id in orders.user_id / cart_items.user_id.
-- Guests are NOT stored here.
-- =====================================================================

CREATE TYPE auth_provider AS ENUM ('LOCAL', 'GOOGLE');

CREATE TABLE users (
    id                bigint        GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email             text          NOT NULL UNIQUE CHECK (email = lower(email)),  -- saved lowercase by the app
    full_name         text          NOT NULL,
    phone             text          NULL,
    auth_provider     auth_provider NOT NULL DEFAULT 'LOCAL',
    password_hash     text          NULL,      -- only for LOCAL
    provider_user_id  text          NULL,      -- only for GOOGLE
    email_verified    boolean       NOT NULL DEFAULT false,
    created_at        timestamptz   NOT NULL DEFAULT now(),
    updated_at        timestamptz   NOT NULL DEFAULT now(),   -- JPA @UpdateTimestamp

    -- LOCAL users must have a password; GOOGLE users must have Google's id
    CHECK (auth_provider <> 'LOCAL'  OR password_hash IS NOT NULL),
    CHECK (auth_provider <> 'GOOGLE' OR provider_user_id IS NOT NULL),

    -- One account per Google user
    UNIQUE (auth_provider, provider_user_id)
);
