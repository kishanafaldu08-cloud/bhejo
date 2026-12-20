-- Lets the group owner see which numbers are invited. The number is encrypted with
-- the inviter's own key (AES-GCM, AAD "group_invites.phone"); lookups still use phone_hmac.
alter table public.group_invites add column phone_enc text;
