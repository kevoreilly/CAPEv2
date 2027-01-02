# Script rules

YARA rules for executed script content: the PowerShell, JScript and VBScript
layers the `scripts` processing module recovers (4104 script blocks, AMSI
buffers, decoded `-EncodedCommand` / `mshta` command lines and submitted
scripts). Other script types will follow.

CAPE ships no rules here. Add your own in `custom/yara/scripts/` (or here).

Each layer is also scanned with the `binaries` category (shown together with
`scripts` hits as "Yara") and the `CAPE` category (shown as "CAPE Yara"; a
`cape_type` such as "Family Payload" sets the family detection when
`[scripts] malfamily = yes`).

What a rule sees:

- Each layer as captured (UTF-8 text from 4104/AMSI ETW, UTF-16LE from
  amsidump and `-EncodedCommand`) and an encoding-normalised copy: UTF-16LE
  converted to UTF-8, null bytes removed, line endings as `\n`. Hits from
  both are merged by rule name.
- Nothing else is changed: case, backticks, carets and other escapes are kept.
  Use `nocase` when you want case-insensitive matching.
- The `filename` external is `<layer sha256>.<ps1|js|vbs>`.
