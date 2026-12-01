-- MASQUE 双配置：每条 config 同时保存 wireguard（singbox_json）与 masque（masque_json）两份 sing-box outbound。
ALTER TABLE configs ADD COLUMN masque_json TEXT NOT NULL DEFAULT '';
ALTER TABLE configs ADD COLUMN masque_key_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE configs ADD COLUMN masque_token_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE configs ADD COLUMN masque_license_enc TEXT NOT NULL DEFAULT '';
