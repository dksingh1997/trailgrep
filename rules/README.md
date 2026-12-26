# Rules

Detection rules shipped with Trailgrep, one rule per YAML file, grouped into packs by folder.
The format is in `docs/spec/detections.md`. Every rule carries its own tests.

Check a folder:

```sh
/usr/bin/python3 -m trailgrep.rulepacks.check rules/aws
```
