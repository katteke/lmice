lmice: Go CLI in `lmicego/`, web GUI in `micedale/`, desktop GUI in `micedale/app/`.
For GUI issues check both clients in failed and healthy states, ship separately with `lmice roll micedale`, and verify the running binary.
Squash agent branches. Run `tools/checks.sh` once on the final staged tree before committing, then ship with `lmice roll`.
