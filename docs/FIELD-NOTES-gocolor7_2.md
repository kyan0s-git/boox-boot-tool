# Field notes: one real Go Color 7 (Gen II)

What happened on one tablet on 2026-12-21/22, kept separate from the design docs
so that measured facts and assumptions do not get mixed. One unit, one firmware
version: treat it as evidence, not as a rule for every device.

No serial numbers, HWIDs or dumps are recorded here. Do not add any.

## The device

| | |
|---|---|
| Model | `GoColor7_2`, firmware 4.1.1 build 6191, Android 13 |
| SoC | Snapdragon 690, SM6350, platform `lito`, `MSM_ID 0x0013f0e1` |
| Storage | eMMC, 512-byte sectors, 80 partitions, 62.5 GB |
| Layout | A/B; ramdisk inside `boot` (header v2, kernel 4.19.157); no `init_boot` or `vendor_boot` |
| Boot state | bootloader locked, verified boot green, dm-verity enforcing |
| Working loader | `0000000000000000_bdaf51b59ba21d8a_fhprg.bin` |

## The brick, and what fixed it

The tablet was stuck on the logo. The owner recalled flashing a Magisk image to
both slots, but `boot_a` and `boot_b` were both byte-identical stock images whose
hash matched the signed vbmeta. **Boot was not the problem.**

The active slot had been set to B, and slot B held no operating system: every
`*_b` logical partition in `super` was zero bytes, and `recovery_b` and
`vbmeta_system_b` were blank. Slot A was intact.

The fix was to rewrite the primary and backup GPT so that slot A was active, with
both originals saved first and both copies read back afterwards. The tablet then
booted. No partition contents were changed. User data had been reset by the time
Android came up (`reboot,factory_reset` in the boot history); the cause was not
established.

**Lesson:** before writing any image, check which slot is active and whether that
slot contains an OS at all. "Stuck on the logo after flashing boot" does not mean
boot is damaged.

## Things that were not as expected

- **`edl rl` is not a safe backup.** It produced a corrupted `super` and dropped
  the last sector of `recovery_a`. Reading in chunks with `edl rs`, twice, and
  comparing hashes gave good copies.
- **`boox backup` is not a full backup.** It reads the profile's `backup_set`
  (29 partitions here). `super`, the modem and about 50 others are not in it.
- **`edl reset` failed twice.** Holding the power button restarted the tablet.
- **Boot must match the installed vbmeta exactly.** "Same version or newer" is
  not enough on a locked bootloader: vbmeta stores the hash of boot, dtbo and
  recovery. `rescue restore --from-golden` does not check this yet.
- **Old firmware disappears.** 4.1.1 returned HTTP 404 from Onyx, so the device
  backup was the only stock copy of the installed version.
- **Rollback.** `vbmeta_system` carries a rollback index (4.2: 1775001600,
  4.3.1: 1793491200). After 4.3.1 has booted, 4.2 may be refused.
- **adb on Windows** did not list the tablet until `ADB_LIBUSB=0` was set and the
  server restarted. It often needed that again after a reconnect.

## Rooting

Not attempted after the recovery. The owner chose the no-root route, which
covered what they wanted. `boox root` therefore remains untested on this model,
and the profile stays `verified = false`.

## Debloat and hardening without root

- 22 packages stayed removed with `pm uninstall -k --user 0`. No crash was traced to a removal.
- Removing `onyxotaservice` also removes manual updates. It was put back, with
  its automatic check turned off.
- **The launcher undoes settings.** `com.onyx` rewrites `ntp_server` and the
  captive-portal URL at every start. A small helper app that puts them back when
  they change was needed; it puts them back shortly after each boot.
- **Onyx freezes newly installed apps**, and `pm enable` alone does not last.
  Turn it off in Apps > snowflake icon > Freeze Settings.
- **NetGuard works without root**, but silently failed to start at boot until
  Android's Always-on VPN was enabled for it. Leave "Block connections without
  VPN" off.
- Wait about 15 seconds after package changes before restarting. One change was
  lost when this was skipped.
- Blocking was checked only by rules and restarts. **It has not been tested online.**

## Screen and speed

- KOReader, Firefox, wallabag and Capy Reader were all set to the `Speed` refresh
  mode, which ghosts more. `HD` suits reading; keep `Speed` for scrolling.
- Precompiling apps (`cmd package compile -m speed -f <package>`) cut the median
  cold start by 5-9% (three starts per app): Firefox 531 to 481 ms, Thunderbird
  564 to 535 ms, Capy Reader 362 to 329 ms.
- Animations were already off, and the processor was about 99% idle. A load average near 5
  is normal here: five e-ink driver threads sit in uninterruptible sleep.

## Launcher (no root)

On 2026-12-22 the stock Onyx launcher was replaced with Kvaesitso
(`de.mm20.launcher2.release`, F-Droid) and set as the default home. App install
and configuration only — no partition write. Folders were replaced with
Kvaesitso's tags. This is a user-config choice, not part of the recovery; noted
here only so the record matches the device.

- **Kvaesitso over Lawnchair + KWGT.** KWGT needs a Google Play sign-in to use
  its widgets; Kvaesitso has its own clock/media widgets and no account, so it
  replaced both.
- **Server Keeper was left in place.** Whether `com.onyx` still rewrites
  `ntp_server` now that it is no longer the home launcher was not re-measured, so
  the helper stays as insurance. The setting-rewrite behaviour above was observed
  while Onyx was the home.
- **Icon pack must match the theme.** On the Light (white) e-ink theme the white
  Arcticons pack (`com.donnnno.arcticons`) is invisible; the black variant
  (`com.donnnno.arcticons.light`, "Arcticons Black") is the one that shows. The
  icon cache regenerates for ~1 minute after a change — a blank home in that
  window is not a failure.
- **The Onyx Music player is a broken MediaSession provider.**
  `com.onyx.musicplayer` registers a session but leaves PlaybackState and metadata
  null, so it cannot drive a now-playing widget. A well-behaved FOSS player
  (Vanilla Music, AntennaPod, NewPipe) is needed for that.
- **Driving the launcher over adb:** a pulled screenshot places bottom-sheet
  buttons ~140 px higher than their real position; take true coordinates from
  `uiautomator dump` instead. Top-of-screen taps map 1:1.
