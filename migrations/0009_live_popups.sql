-- Popup rules: end-user popups that are shown for real (mode 'live'),
-- next to PatchOps' recorded-only notifications ('simulation').
ALTER TABLE notification_actions DROP CONSTRAINT IF EXISTS notification_actions_mode_check;
ALTER TABLE notification_actions ADD CONSTRAINT notification_actions_mode_check CHECK (mode IN ('simulation', 'live'));
