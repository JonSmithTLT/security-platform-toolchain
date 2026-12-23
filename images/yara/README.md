# yara

Runs offline YARA scans.

Mount rules at `/rules` and the target at `/workspace`, or override
`YARA_RULES` and `YARA_TARGET`.

`YARA_RULES` is a folder, or one rule file. The scan uses every `.yar` and
`.yara` file in the folder and its subfolders, but not symbolic links in it. Two
files can use the same rule name. Leave out index files that include the others, or
each match is reported twice.

The job reports `failure` if a rule file does not compile, or if the scan cannot
read all the rules or all of the target. It keeps the matches that it found.
The scan does not follow symbolic links in the target, so it misses content that
is only behind a link. The console log gives the number of links.
A folder without rule files gives an empty result and `success`. Warnings and
errors go to `logs/yara.log`, not to the findings.
