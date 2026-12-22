# Private APK intake and local worker controls

## Execution model

Static analysis uses locally installed APKTool and Androguard in a fresh Python
subprocess. APK files are never installed, emulated, imported as Python modules,
or executed. The worker performs ZIP, manifest and DEX inspection only.

A subprocess is not a security sandbox. Parsers run with the account's filesystem
and network privileges. Environment filtering and resource limits do not enforce
network isolation or prevent a compromised parser from accessing other files.
Use a dedicated account or VM with an OS policy appropriate for the approved
corpus when stronger separation is needed. This repository does not provision
that policy. Same-account tampering and administrator access are outside the
private-storage boundary.

T05 is partial: storage and local worker preparation are available, while
provisioning and acceptance of the restricted Linux worker remain deferred.
Choosing where to host that worker is independent of the team's development OS.
Completion requires verifying file/network denial and the required resource
budgets on the actual worker; passing the local parser tests does not establish
those guarantees. No Docker installation is required or provided.

## Setup and configuration

Use Python 3.11+ and Java 17+. In an activated virtual environment:

```powershell
python -m pip install -e ".[dev,api,analysis]"
python -m androidsafe.tools
git config core.hooksPath .githooks
python -m androidsafe.intake --policy analysis-policy.toml init
python -m androidsafe.intake --policy analysis-policy.toml add C:\private-input\sample.apk
python -m androidsafe.analysis C:\private-input\sample.apk --policy analysis-policy.toml
python -m androidsafe.intake cleanup
python -m androidsafe.intake cleanup --apply
```

POSIX systems accept ordinary POSIX paths. `--workspace PATH` selects a trusted
workspace; storage always lives beneath `PATH/.private/androidsafe`. Upload
filenames never select destination names. An external workspace must ignore
`.private` if it is a Git repository. Originals are copied, never moved.

`analysis-policy.toml` contains trusted, nonsecret operator settings. Unknown
settings, nonpositive integers and nonfinite CPU values fail validation. Service
keys are read only by `load_settings()`; the analyzer does not need them.

| Setting | Default | Local enforcement |
| --- | --- | --- |
| `max_apk_bytes` | 100 MiB | Before and during intake copy; worker ZIP validation |
| `timeout_seconds` | 120 seconds | Intake worker and analyzer wall deadlines; POSIX CPU limits |
| `cpu_count` | 1 | Reserved compatibility setting; local workers do not enforce a CPU quota |
| `memory_bytes` | 512 MiB | Linux intake/parser address-space limit; no equivalent on macOS/Windows |
| `max_extracted_bytes` | 512 MiB | Expanded ZIP-byte limit; analyzer scratch monitoring |
| `max_entries` | 10,000 | ZIP record limit and analyzer scratch-entry monitoring |
| `max_compression_ratio` | 100:1 | Per-entry declared expanded/compressed ratio |
| `retention_days` | 7 days | Explicit cleanup by modification time |
| `allowed_extension` | `.apk` | Case-insensitive source suffix |

Java has an additional 256 MiB heap ceiling and a decoding deadline of at most
60 seconds. Its full process memory is not capped by that heap setting. The Linux
Python address-space limit is applied after Java completes so that it does not
prevent the JVM from reserving its virtual address space. Resource usage is not
bounded in aggregate across the process tree. macOS uses POSIX CPU/core-dump
limits but skips the unsupported address-space setting; Windows relies on wall
deadlines and the input/output checks. Limits are not a substitute for an OS policy.

## Intake validation

Accepted means structurally admissible, not benign, signed, installable or valid
Android bytecode. Intake never extracts ZIP entries or decodes Android XML/DEX.
It streams entries in a separate Python subprocess to check sizes and CRCs.
That subprocess starts in the private staging directory with a filtered environment
and private home/temp paths. Provider keys and Python/Java option overrides are
not inherited. This does not prevent reading files using the account's privileges.

ZIP metadata is capped at 4 KiB per central record and 1 KiB per name. Streaming
uses 64 KiB chunks. ZIP64, multidisk ZIPs, encrypted entries, unsupported
compression, duplicate/case-colliding paths, file/directory conflicts, links,
devices, traversal, absolute paths, backslashes, control characters, NTFS streams,
Windows reserved names, non-ASCII names and trailing dots/spaces are rejected.
ZIP_STORED and ZIP_DEFLATED are supported. The standard manifest must be nonempty;
`--require-dex` additionally requires nonempty `classes.dex`. Resource-only APKs
may otherwise have no DEX. These conservative rules can reject usable APKs.

## Private storage and publication

```text
.private/
  tools/                 checksum-verified APKTool JAR
  androidsafe/
    incoming/            <sha256>.apk
    quarantine/          <sha256>.apk
    tmp/                 random .part staging files
    results/             <sha256>.analysis.json
    logs/                reserved for bounded events
    .lock                exclusive storage-operation lock
```

Fully received invalid archives are quarantined. Oversized or interrupted copies
publish no partial upload. Source filenames and APK-selected paths are never used
for result publication. Digests are computed from actual file bytes. Duplicate
intake refreshes retention on the same digest path.

Directories/files use 0700/0600 on POSIX. Windows uses protected owner-only DACLs.
Links and reparse points, including ancestor junctions, are rejected; existing
hardlinked storage objects fail checks. Trusted parents and a local filesystem
are required. These portable checks do not defeat a same-account rename race.
Publication uses a same-filesystem atomic replacement after file fsync. Intake
also syncs the POSIX destination directory; analysis reports do not promise
survival of a directory entry across sudden power loss.

`.gitignore`, the optional pre-commit hook and CI guard reject private data,
models, environment files and common APK/DEX artifacts. Hooks can be bypassed;
review staged files and require CI on shared branches. Nothing can reliably find
an arbitrary secret renamed as ordinary source code.

## Analyzer lifecycle

The controller accepts only admitted content-addressed APKs and verifies the
APKTool JAR's pinned checksum before launching it. It passes a fixed argument
list with no shell, a minimal OS environment, and a private temporary working
folder. Python runs with `-I`. Provider keys, Python path overrides and injected
Java options are not forwarded. The worker repeats archive validation using the
same operator policy, runs APKTool, then parses the original archive with
Androguard. Detailed parser output is discarded.

The parent bounds protocol capture to 8 MiB and monitors scratch size/count while
the worker runs and once after completion. Monitoring is periodic, not a hard disk
quota: a fast write can exceed the threshold before termination. Temporary trees
are separate from retention-managed storage and are removed after the worker
stops. A crash of the controller can leave a temporary directory requiring manual
cleanup after verifying the processes have stopped.

POSIX workers start in a separate session; cleanup kills the process group,
including Java, even after the worker exits. On Windows the controller uses
`taskkill /T /F` while the worker is alive. The trusted worker waits for Java
before returning normally. This is ordinary child-process cleanup; it cannot
contain a compromised process that deliberately escapes its group or launches
untracked processes. Failures produce a fixed result code and never a partial
vector. See [the local analysis instructions](../README.md#static-analysis-and-apk-parsing-t08)
and [the feature contract](feature-contract.md).

The storage lock covers analysis and publication, serializing them with intake
and retention cleanup. The low-level runtime does not acquire this lock when
called independently. The controller never promotes a worker-selected filename
or filesystem tree to results. Manifest XML in a validated report remains
untrusted private evidence; do not render it as HTML or treat it as instructions.

## Retention and recovery

Cleanup is dry-run by default. `--apply` removes expired regular files directly
inside the five storage areas, using the exclusive cutoff
`mtime < now - retention_days * 86400`. It does not recurse. Links, reparse points,
hardlinks, subdirectories or special files fail preflight before deletion.
Keep the JAR outside those five areas so retention does not remove installed tools.
The `.private/corpus` tree, including sample membership and frozen manifests/locks,
is outside these areas and is not subject to this cleanup. No cleanup scheduler
is installed; operators invoke the command explicitly.

A controller crash can leave `.part` files or `.lock`. Verify no controller or
analyzer is active before manually removing a stale lock, then run cleanup.
Never automatically break locks by PID or age. Retention is not a total disk
quota or secure erasure. Deletion failures may require a retry.

## Verification

```powershell
python -m ruff check .
python -m pytest
python -m androidsafe.repository_guard
```

Set `APKTOOL_JAR` to the absolute installed JAR path to include the real-tool
integration tests. They use generated, unlabeled Android binary XML and DEX
fixtures. CI installs Java and APKTool and runs these tests on Linux, Windows and
macOS with Python 3.11/3.12. Local results do not establish that remote CI passed.

No network-denial, filesystem-sandbox or total-memory guarantee is claimed for
this local runtime. T05's stronger restricted-environment acceptance must be
reviewed separately under the selected host/VM policy. Real-pilot acceptance
still requires approved T06 label/source records for the actual samples.

T13 adds a loopback-only development API entrypoint and a separate private scan
metadata directory. Its owner access checks are application controls, not an OS
sandbox. `.private/scans` records expire by creation time and use the explicit
`androidsafe.scan_worker cleanup` preview / `cleanup --apply` commands. Intake
cleanup still touches only the original five artifact areas. Neither cleanup
removes `.private/api-auth.json`, tools or the research corpus. See the existing
[T13 instructions](../README.md#upload-scan-orchestration-and-status-endpoints-t13)
for credential rotation, one-job orchestration and manual interruption recovery.
