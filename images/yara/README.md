# yara

Runs offline YARA scans.

Mount rules at `/rules` and the target at `/workspace`, or override
`YARA_RULES` and `YARA_TARGET`.

`YARA_RULES` is a folder. The scan uses every `.yar` and `.yara` file in it and
in its subfolders. Two files can use the same rule name. If one file does not
compile, the job reports `failure`. Warnings and errors go to `logs/yara.log`,
not to the findings.
