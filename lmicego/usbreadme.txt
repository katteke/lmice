@ROLE@'s backup, and what brings it back

This folder holds @ROLE@'s newest nightly backup (encrypted) and RESTORE.sh,
which puts @ROLE@ back on another computer.

If @ROLE@ is gone:
1. Take any Linux computer (Linux Mint, Ubuntu or Debian) with the internet,
   and log in as the person who will use it.
2. Plug this stick in, open a terminal in this folder and type:
       sh RESTORE.sh
3. It first says what that computer still needs (Tailscale, Docker) and
   what to do about it. Then it asks once for the computer's password (sudo)
   and once for the private age key (AGE-SECRET-KEY-1...). Get it from
   the device that decrypts backups or a separate recovery copy.
   Never store it on this stick or paste it into chat.

Test recovery without restoring files: sh RESTORE.sh --check
Passing checksums alone does not prove that the key opens the backup.

Running it twice is safe: what it replaces is kept aside.
Written by lmice backups usb on @ROLE@; it refreshes this folder with every copy.
