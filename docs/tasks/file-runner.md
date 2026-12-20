# Shared file runner

Choose a task in the sender's verified START-HERE guide. This component
supplies the runner and report writers shared by those tasks. Keep the
hash-verified START-HERE.md beside your receipt for return and rollback.
Installed commands come from the selected tasks in the independently
trusted receipt.

On return, verify the launcher and active runner against that receipt
before starting Python. Run `"${jobs[@]}" check` in the verified reporting
environment. It checks the selected files, prints the command names and
shows the paths to their individual guides. Use `"${jobs[@]}" COMMAND --help`
for arguments. Keep the preceding receipt, applied plan and inputs when
updating. An interrupted job needs a new output directory.
