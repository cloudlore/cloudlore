# Changes

## 0.1.0 (not released yet)

The first release.

- `sync` copies the configuration of 25 AWS services, in one or more regions, to files and a SQLite database.
- `show`, `used-by`, `find`, `unused`, `diff`, `coverage` and `sql` answer questions from the copy, without a login.
- `unused` and `used-by` also say what cloudlore did not look at, such as older versions of a launch template. So "nothing uses it" never stands alone if nobody can know.
- `used-by` names what applies to a resource from outside, such as the block on public access of a bucket and the policies for the cluster of a database or the event bus of a rule. Answers about a role say when it was last used.
- A sync never deletes files that you put into the copy, and keeps the old copy if a list or many settings can no longer be read.
- `skill` teaches these commands to an AI agent.
- `--strict` refuses a profile whose own policies allow more than reading.
- Programs for macOS 13 or newer and for Linux, on ARM and Intel.
