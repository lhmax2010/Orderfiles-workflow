#!/bin/sh
# Render the two authorized pilots with placeholders. This example runs no device command.
set -eu
test "${2:-}" = --print-only || { printf '%s\n' 'usage: dv2-pilot.sh dali|gstreamer --print-only' >&2; exit 2; }
case "$1" in
dali)
cat <<'PLAN'
DV-2a | expected controlled reboots 4 | at most one eligible retry per boot slot, three per pilot
RPM queries run directly. RPM mutations check UID 0 and the configured temporary directory.
1  acquire both <DEVICE_LOCKS>; sdb -s <DEVICE> shell <READ_SERIAL_ONLY>
   sdb -s <DEVICE> shell <AUDIT_STOCK_ELF_RPM_SMACK_HOOKS_DISPLAY_REMOUNTS_BOOT_PROOF>
   STOP before writes on identity, mount, payload, display or boot gate mismatch.
2  sdb -s <DEVICE> root on
   sdb -s <DEVICE> push <STOCK_RPM_ROOT>/<PACKAGE_RPM> <ENTRY_STAGING>/stock-<PACKAGE>.rpm
   sdb -s <DEVICE> push <ENTRY_RPM_ROOT>/<PACKAGE_RPM> <ENTRY_STAGING>/training-<PACKAGE>.rpm
   sdb -s <DEVICE> push <ENTRY_HELPER_RPM> <ENTRY_STAGING>/entry-runtime.rpm
   sdb -s <DEVICE> shell <AUDIT_BACKUP_AND_VERIFY_STAGED_RPMS_USING_STOCK_ENTRY_AND_HELPER_PINS>
   sdb -s <DEVICE> shell 'mount -o remount,rw /'
   sdb -s <DEVICE> shell <VERIFY_ENTRY_STAGED_SHA256_AND_PER_FILE_RPM_OWNERSHIP>
   sdb -s <DEVICE> shell 'rpm -U --replacepkgs --replacefiles <ENTRY_AND_HELPER_RPMS>'
   sdb -s <DEVICE> shell <CLEAN_ADMITTED_LICENSE_PATHS>
   sdb -s <DEVICE> shell 'chsmack -a _ <HELPER>; chsmack -a "*" <PROFILE_DIR>'
   sdb -s <DEVICE> shell <VERIFY_AND_RESTORE_STOCK_HOOKS>
   sdb -s <DEVICE> shell <WRITE_PROFILE_ENV_IN_SYSTEM_AND_USER_CONFD>
   sdb -s <DEVICE> shell <VERIFY_ENV_SHA256_AND_PROFILE_SMACK>
   sdb -s <DEVICE> shell 'systemctl --no-pager --no-block reboot'
   sdb connect <DEVICE>  # after scoped disconnect and TCP recovery
   sdb -s <DEVICE> shell <READ_SERIAL_ONLY_THEN_VERIFY_ENTRY_BOOT_AND_UID>
   STOP on unapproved boot/SMACK failure or missing staged data.
3  sdb -s <DEVICE> shell 'app_launcher -s <TRAIN_APP_1>'; observe first frame; sdb -s <DEVICE> shell 'app_launcher -t <TRAIN_APP_1>'
   sdb -s <DEVICE> shell 'app_launcher -s <TRAIN_APP_2>'; observe first frame; sdb -s <DEVICE> shell 'app_launcher -t <TRAIN_APP_2>'
   repeat the two TRAIN apps once; then repeat the apps in reverse order for the instrumented HELD_OUT capture.
   TRAIN only: snapshot the two resident processes and terminate normally to flush their profiles.
   sdb -s <DEVICE> shell 'app_launcher -t <RESIDENT_IME>'; sdb -s <DEVICE> shell 'app_launcher -t <RESIDENT_SYSTEM_UI>'
   sdb -s <DEVICE> root on; sdb -s <DEVICE> shell <AUDIT_EXITED_PROFILES_AND_SHA256>
   sdb -s <DEVICE> pull <STABLE_ENTRY_FILES> <PRIVATE_CAPTURE>; sdb -s <DEVICE> root off
   STOP on unexpected boot, failed render/exit, malformed profile, or UID mismatch.
4  sdb -s <DEVICE> root on; sdb -s <DEVICE> shell 'mount -o remount,rw /'
   sdb -s <DEVICE> shell <VERIFY_ENTRY_STOCK_STAGED_SHA256_AND_PER_FILE_RPM_OWNERSHIP>
   sdb -s <DEVICE> shell 'rpm -U --replacepkgs --replacefiles <STOCK_RPMS>; rpm -e orderfile-entry-runtime'
   sdb -s <DEVICE> shell <VERIFY_AND_RESTORE_STOCK_HOOKS>
   sdb -s <DEVICE> shell <REMOVE_SYSTEM_AND_USER_PROFILE_CONFD_AND_ONLY_NEW_EMPTY_DIRS>
   sdb -s <DEVICE> shell 'systemctl --no-pager --no-block reboot'
   sdb connect <DEVICE>  # after scoped disconnect and TCP recovery
   sdb -s <DEVICE> shell <READ_SERIAL_ONLY_THEN_VERIFY_STOCK_AND_UID>
   STOP and preserve the recovery receipt if stock differs.
5  orderfile-workflow v12 prepare-device-handoff --plan <PINNED_INPUTS> --receipt <FRESH_TRAIN_RECEIPT> --scratch <SCRATCH> --output <HANDOFF>
   verify a shared capture digest for both scenes, then bind each package's Generation and native Release to it.
   STOP on mismatched capture or route, changed ranks, missing inputs, or failed native validation.
6  STOP unless the deployment boot matches the fixed capture's stock restoration boot and each package's route, capture and Release match the plan.
   sdb -s <DEVICE> shell <READ_SERIAL_ONLY_THEN_REAUDIT_STOCK>; sdb -s <DEVICE> root on
   sdb -s <DEVICE> push <STOCK_RPM_ROOT>/<PACKAGE_RPM> <RELEASE_STAGING>/stock-<PACKAGE>.rpm
   sdb -s <DEVICE> push <RELEASE_RPM_ROOT>/<PACKAGE_RPM> <RELEASE_STAGING>/training-<PACKAGE>.rpm
   sdb -s <DEVICE> shell <VERIFY_STOCK_AND_RELEASE_DIGESTS_AGAINST_THEIR_OWN_PLANS>
   verify the candidate warm archive against the digest in the approved deployment plan.
   sdb -s <DEVICE> push <PINNED_WARM_HOOKS> <RELEASE_STAGING>
   sdb -s <DEVICE> shell <VERIFY_RELEASE_STAGED_SHA256_AND_PER_FILE_RPM_OWNERSHIP>
   sdb -s <DEVICE> shell 'mount -o remount,rw /; rpm -U --replacepkgs --replacefiles <RELEASE_RPMS>'
   sdb -s <DEVICE> shell <CLEAN_LICENSE_PATHS_AND_RESTORE_WARM_HOOKS>
   sdb -s <DEVICE> shell 'systemctl --no-pager --no-block reboot'; sdb connect <DEVICE>
   sdb -s <DEVICE> shell <READ_SERIAL_ONLY_THEN_CHECK_RELEASE_BOOT_AND_UID>
   sdb -s <DEVICE> shell 'app_launcher -s <HELD_OUT_APP_1>'; verify render; sdb -s <DEVICE> shell 'app_launcher -t <HELD_OUT_APP_1>'
   sdb -s <DEVICE> shell 'app_launcher -s <HELD_OUT_APP_2>'; verify render; sdb -s <DEVICE> shell 'app_launcher -t <HELD_OUT_APP_2>'
   STOP after stock recovery if Release, HELD_OUT or candidate boot proof fails. A successful retry must name the candidate arm.
7  sdb -s <DEVICE> root on
   sdb -s <DEVICE> shell <VERIFY_RELEASE_STOCK_STAGED_SHA256_AND_PER_FILE_RPM_OWNERSHIP>
   sdb -s <DEVICE> shell 'mount -o remount,rw /; rpm -U --replacepkgs --replacefiles <STOCK_RPMS>'
   sdb -s <DEVICE> shell <CLEAN_LICENSE_PATHS_AND_RESTORE_STOCK_HOOKS>
   sdb -s <DEVICE> shell 'systemctl --no-pager --no-block reboot'; sdb connect <DEVICE>
   sdb -s <DEVICE> shell <READ_SERIAL_ONLY_THEN_VERIFY_FULL_STOCK_AND_UID>
   STOP signing unless stock was independently verified in the new boot.
8  report-device-release; sign-device <NEW_PRIVATE_SIGNED_DIRECTORY>; export_device_receipts.py; verify_device_receipts.py
   Recompute each Release order contract from its pinned target manifest and emitted names before accepting the export.
   STOP on an original receipt digest mismatch, wrong HELD_OUT scenario, wrong app order, or missing frame proof.
PLAN
;;
gstreamer)
cat <<'PLAN'
DV-2b | expected controlled reboots 3 | expected cold service restarts 2 | no statistics
Prepare each arm_plan before device admission from the approved host RPM, ELF, SMACK and service inputs.
Each arm and stock recovery must use exactly the RPM packages in the approved arm plans.
1  acquire both <DEVICE_LOCKS>; sdb -s <DEVICE> shell <READ_SERIAL_ONLY>
   sdb -s <DEVICE> shell <AUDIT_STOCK_RPM_ELF_SMACK_DISPLAY_MEDIA_REMOUNTS_BOOT_PROOF>
   sdb -s <DEVICE> root on; sdb -s <DEVICE> push <PINNED_RPMS_AND_MEDIA> <STAGING>
   sdb -s <DEVICE> root off; sdb -s <DEVICE> shell 'id -u'
   STOP before installation on a failed baseline, media, safety or backup check.
2  Repeat for A, then G:
   sdb -s <DEVICE> root on; sdb -s <DEVICE> shell 'mount -o remount,rw /'
   sdb -s <DEVICE> shell <VERIFY_ARM_STAGED_SHA256_AND_PER_FILE_RPM_OWNERSHIP>
   sdb -s <DEVICE> shell 'rpm -U --replacepkgs --replacefiles <ARM_RPMS>'
   sdb -s <DEVICE> shell <VERIFY_INSTALLED_ELF_SMACK_AND_STOCK_HOOKS>
   sdb -s <DEVICE> shell 'systemctl --no-pager --no-block reboot'; sdb connect <DEVICE>
   sdb -s <DEVICE> shell <READ_SERIAL_ONLY_THEN_VERIFY_SAME_ARM_RPMS_AND_DIFFERENT_BOOT>
   sdb -s <DEVICE> root on; sdb -s <DEVICE> shell 'systemctl --no-pager restart <APPROVED_HEALTHY_PLAYBACK_SERVICE>'
   sdb -s <DEVICE> shell <VERIFY_ARM_PLAN_SERVICE_BOOT_ID_AND_NEW_PID_BIRTH_TICKS>; sdb -s <DEVICE> root off
   STOP unless the cold restart evidence identifies the arm plan's approved service in the current boot.
   sdb -s <DEVICE> shell <PLAY_ONCE_AND_READ_TIMED_CODE_PSS_COLD>
   sdb -s <DEVICE> shell <PLAY_ONCE_AND_READ_TIMED_CODE_PSS_HOT>
   sdb -s <DEVICE> shell <PLAY_ONCE_AND_READ_TIMED_CODE_PSS_HOT>
   STOP and recover stock on failed arm/payload/boot/metric gates or exhausted MISSED budget.
3  sdb -s <DEVICE> root on; sdb -s <DEVICE> shell 'mount -o remount,rw /'
   sdb -s <DEVICE> shell <VERIFY_STOCK_STAGED_SHA256_AND_PER_FILE_RPM_OWNERSHIP>
   sdb -s <DEVICE> shell 'rpm -U --replacepkgs --replacefiles <STOCK_RPMS>'
   sdb -s <DEVICE> shell <RESTORE_STOCK_HOOKS_AND_REMOVE_STAGING>
   sdb -s <DEVICE> shell 'systemctl --no-pager --no-block reboot'; sdb connect <DEVICE>
   sdb -s <DEVICE> shell <READ_SERIAL_ONLY_THEN_VERIFY_FULL_STOCK_AND_UID>
   STOP without smoke acceptance if stock differs.
4  orderfile-workflow v12 verify-in-boot --output <PRIVATE_SMOKE_RECEIPTS>
   STOP unless the index binds a passing per-file RPM replacement inventory for each arm and stock restoration.
PLAN
;;
*) exit 2 ;;
esac
