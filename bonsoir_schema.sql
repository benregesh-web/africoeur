CREATE TABLE IF NOT EXISTS bonsoir_users(
 id BIGSERIAL PRIMARY KEY,
 phone TEXT UNIQUE NOT NULL,
 password TEXT NOT NULL,
 name TEXT NOT NULL,
 age INTEGER NOT NULL CHECK(age >= 18),
 city TEXT NOT NULL DEFAULT '',
 area TEXT NOT NULL DEFAULT '',
 bio TEXT NOT NULL DEFAULT '',
 is_admin BOOLEAN NOT NULL DEFAULT FALSE,
 blocked BOOLEAN NOT NULL DEFAULT FALSE,
 created_at BIGINT NOT NULL,
 last_seen BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS bonsoir_photos(
 id BIGSERIAL PRIMARY KEY,
 user_id BIGINT NOT NULL REFERENCES bonsoir_users(id) ON DELETE CASCADE,
 object_name TEXT UNIQUE NOT NULL,
 sort_order INTEGER NOT NULL DEFAULT 0,
 created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS bonsoir_invitations(
 id BIGSERIAL PRIMARY KEY,
 sender_id BIGINT NOT NULL REFERENCES bonsoir_users(id) ON DELETE CASCADE,
 recipient_id BIGINT NOT NULL REFERENCES bonsoir_users(id) ON DELETE CASCADE,
 meeting_date DATE NOT NULL,
 meeting_time TIME NOT NULL,
 message TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','declined')),
 created_at BIGINT NOT NULL,
 responded_at BIGINT
);
CREATE INDEX IF NOT EXISTS bonsoir_invitations_recipient_idx ON bonsoir_invitations(recipient_id,status,created_at DESC);

CREATE TABLE IF NOT EXISTS bonsoir_push_subscriptions(
 id BIGSERIAL PRIMARY KEY,
 user_id BIGINT NOT NULL REFERENCES bonsoir_users(id) ON DELETE CASCADE,
 endpoint TEXT UNIQUE NOT NULL,
 subscription TEXT NOT NULL,
 updated_at BIGINT NOT NULL
);

ALTER TABLE bonsoir_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE bonsoir_photos ENABLE ROW LEVEL SECURITY;
ALTER TABLE bonsoir_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE bonsoir_push_subscriptions ENABLE ROW LEVEL SECURITY;
