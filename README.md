# brig

brig runs a command or a coding agent in a fresh Mac OS X 10.9 VM, with the
current folder mounted, as one binary and no root. The agent gets a real
machine to break instead of yours.

| Tool | Start | Workspace |
|---|---|---|
| Cirrus `chamber` | `chamber claude` | current folder, mounted |
| Docker Sandboxes | `sbx run claude` (`--clone` optional) | current folder, mounted |
| Anthropic `srt` | `srt claude` | current folder |
| **brig** | `brig claude` (`--clone` optional) | current folder, mounted |

Linux KVM hosts; 10.9 Macs come with the Fusion backend.
