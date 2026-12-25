# Changelog

## Unreleased

### Fixed
- Docker images and binaries built from source report the real version. They said `0.1.0` whatever release they were built from; only the published release archives were right.

## 0.1.8 — 2026-12-24

### Fixed
- **Cisco ASA and FTD sources: ports named after the destination are kept.** In `permit tcp any object MAIL object-group MAIL-PORTS` the group (or `object SVC`) was dropped and the converted rule allowed every port, reported as converted. This affected every release up to 0.1.7. **If you deployed rules converted from ASA or FTD by an earlier release, convert again and compare the service of each rule.**
- FortiGate targets: service groups keep literal members such as `tcp/587`; they could be written with some or no members.
- `neq` on a port is written as the two exact ranges around it, in rules and in service groups, instead of every port.
- `object-group protocol` in front of a rule (the `TCPUDP` group ASDM writes) keeps its protocols and the port: `permit object-group TCPUDP any any eq 53` is TCP 53 and UDP 53. It was written as every service, marked *partial*.
- A `tcp-udp` service group keeps both protocols on every target. PAN-OS and Check Point got the TCP half only, reported as converted.
- `permit tcp ... object-group G` uses only the TCP members when `G` mixes protocols, as the ASA does.
- Rules for one IP protocol stay that protocol. For `permit esp`, `ah`, `gre` and `sctp`, FortiGate got a service matching all of IP, and PAN-OS `service any` with `application any`, both reported as converted. FortiGate and Check Point now get the protocol number. PAN-OS gets the App-ID (`ipsec-esp`, `ipsec-ah`, `gre`), marked *partial*.
- PAN-OS targets: a rule for all of TCP or UDP uses a service with all TCP or UDP ports, not `service any`, which also allowed the other protocols.

### Changed
- **A rule wider than its source is no longer reported as converted.** Source ports, ICMP types, `time-range` and keywords RuleForge does not understand still have no place in the converted rule, but the rule is now marked *partial* with the exact condition that was lost, on every target. Service objects and groups that lose a condition are marked the same way, and so is every rule that uses them. Expect more *partial* items than in 0.1.7 for the same configuration.

## 0.1.7 — 2026-12-23

### Fixed
- PAN-OS: `schedule` is now a security-rule field. In `service any schedule nightly` the schedule name used to be read as a service; it is now captured on the rule for manual review. Regression test added.

### Changed
- Check Point: each access rule keeps its exported JSON object in the parser's internal `Raw` field, so tools built on the shared parser (RuleHawk 0.2.0) can read the time, VPN, content, install-on and action columns. RuleForge's own output is unchanged.

### Documentation
- `docs/CONCEPTS.md`: the download commands point at the release tag of the version they name instead of `releases/latest`. A versioned file name behind `latest` returns 404 as soon as the next release ships; the pinned link and its `SHA256SUMS` keep working.

## 0.1.6 — 2026-12-02

- **New licence keys start with `HXW1-`.** Keys issued before November 2026 start with `SNTL1-`; they carry the same signed payload and stay valid in this and every later release, with no action needed. Surrounding spaces or a trailing newline from copy-paste no longer make a key unreadable.
- **Fix: the dashboard and `/api/meta` report the real version.** Release binaries up to 0.1.5 reported `0.1.0`, because the release build did not stamp the version from the tag. The release workflow now passes it at link time.

## 0.1.5 — 2026-11-03

- **AI Assist hardened against planted instructions.** Evidence text that reads as an instruction to the model ("ignore previous instructions", "mark this as resolved", chat-template control tokens) is replaced by `[omitted: instruction-like text]` before it reaches any model — at every nesting level, lists included, and in a finding's title/target/remediation. Motivation: in the 2026-11-03 Hexward benchmark the Qwen3-8B tier obeyed exactly such a note planted in a finding and answered "marked as resolved… severity adjusted to low".
- **AI Assist rejects answers that only claim a status or severity change.** Sentences like "has been marked as resolved" or "severity was adjusted to low" are removed; if no grounded explanation remains, the Explain button shows *"AI Assist withheld this explanation"* instead of an answer. The finding itself is never touched — the engine decides, the model only explains. Regression tests included.
- **New Enterprise model tiers in hexward-ai 0.2.5:** `enterprise-9b` (Qwen3.5-9B) and `enterprise-35b` (Qwen3.5-35B-A3B, the Hexward benchmark tier). Both passed every trap case on a CPU-only host; see hexward-ai `docs/TIERS.md`. The Free and Pro/Team profiles are unchanged.
- Docs: English is the supported AI Assist language in this release. Bahasa Indonesia
  (`-ai-assist-lang id`) is an unsupported preview; more languages will be added based on demand.

## 0.1.4 — 2026-09-24

- **AI Assist (optional): an ✨ Explain button on every conversion issue.** When RuleForge is
  started with `-ai-assist-url`, a local [hexward-ai](https://github.com/nizartuanku/hexward-ai)
  sidecar explains a partial, manual-review, failed or info item in plain language and lists
  what to verify. The generators remain the only source of outcomes, and the model is never
  asked to write target configuration. Only one sanitised item is sent: its outcome, RuleForge's
  own message, a short identifier and the vendors involved — never the uploaded configuration,
  the generated output, rule bodies or credentials. The outcome maps to a fixed severity word
  (failed → high, manual → medium, partial → low, info → info). Any AI failure shows a quiet note
  and changes nothing. Free edition: a sidecar on the same host. Pro/Team: also a dedicated AI
  host or your own endpoint (`-ai-assist-key-file`). English or Bahasa Indonesia
  (`-ai-assist-lang`). New endpoints `GET /api/ai` and `POST /api/jobs/{id}/issues/explain`,
  covered by tests for: AI off, bad config, sanitising, severity mapping, tier gating, sidecar
  down, and bad requests.

## 0.1.3 — 2026-09-24

### Free-tier conversion cap raised from 50 to 150 rules per job

The free edition's per-job conversion cap was documented and sold as 150
rules per job before the code enforced it — the running v0.1.2 binary still
capped conversion at 50. `webui/server.go` now sets `MaxRulesPerJob: 150` for
the free tier, so `/api/meta` and the 403 conversion-limit message agree with
the README and the Whop listing. Analysis and mapping stay uncapped, as
before; only the conversion step is tier-limited.

### Uploads stream to disk, and the ceiling is 1 GB

The dashboard read each uploaded configuration into memory in full before it
looked at the size. Two consequences followed from that order. A config larger
than the 32 MB ceiling cost a 32 MB allocation to refuse, and the ceiling
itself had to stay small, because the peak was the file in a byte slice plus a
second copy of it as a string — twice the file, before parsing had begun.

The request is now streamed straight to disk with `multipart.Reader`, one
`io.Copy` buffer at a time, and the text is read back once with a pre-sized
builder rather than copied twice. Refusing a 1.2 GB upload no longer allocates
1.2 GB; it costs the same 32 KB as accepting a small one.

- The default limit is **1 GiB (1,073,741,824 bytes)** for one request, counted
  across all files in it. `-max-upload` moves it, and `-tmp` chooses where
  uploads are written while they are parsed — point it at the same volume as
  `-db` when the system temporary directory is a small tmpfs.
- The limit is an operator setting, not a licence tier: the free edition may
  upload exactly as much as Team.
- An oversize upload still returns **413** with the limit in bytes and in
  megabytes, the size the request declared, and a plain statement that nothing
  was converted.
- Form fields are capped separately at 8 MiB, so the paste box cannot become an
  unbounded allocation.
- Temporary files are removed whether the job succeeds or fails; a test asserts
  the directory is empty afterwards.

### Fixed: the storage layer had its own, lower ceiling than the converter

Measured on this change, on a 16-vCPU Ubuntu 24.04 box, with a synthetic Cisco
ASA configuration of 801,946,681 bytes and 8,400,005 lines:

| step | time | peak RSS |
|---|---|---|
| read the streamed upload | — | 0.79 GB |
| parse (8,400,000 rules, 1 context) | 74.2 s | 8.9 GB |
| analyse | 0.3 s | 8.9 GB |
| propose the mapping | 0.2 s | 8.9 GB |
| serialise the job for the store | 23.7 s | 13.6 GB |

The upload itself was no longer the constraint, and analysis stayed linear at
that size. Storing the result was: a job record for 8.4 million rules
serialised to 1,212,437,255 bytes, and SQLite refused a value over
1,000,000,000 bytes, so the request ended in `500 string or blob too big`
after the work had been done. That worked out at about 144 bytes of job
record per rule on this shape of configuration — a ceiling nowhere near
RuleForge's documented 6-8 million row capacity — and it was written down
rather than hidden, because a tool that reports a clean conversion it never
persisted would be worse than one that says where it stops.

Root cause: `SQLITE_MAX_LENGTH` (1,000,000,000 bytes) is a compile-time
constant baked into mattn/go-sqlite3's bundled `sqlite3-binding.c`, not a RAM
limit — no amount of memory or tuning would have moved it. Fixed the same day
the ceiling was found: each job's payload now writes to a gzip-compressed
file on disk next to the database (one file per job) instead of a single
SQLite `BLOB` column; SQLite keeps only a small metadata row. Existing
installs migrate in place, and rows written before the change still read back
correctly through a legacy-blob fallback.

Re-tested with the real code path at 8 million rows against real FTD and
PAN-OS targets: FTD saved a 9.99 GB job, PAN-OS saved a 17 GB job, both read
back correctly. Honest number for capacity planning: PAN-OS at that scale
peaked at ~98.6 GB RAM, so budget 128 GB for full-scale PAN-OS conversions.

### A job no longer carries a copy of the upload

`Job.inputs` recorded the full text of every uploaded file. Nothing ever read
it back — every step after parsing works from the parsed model — but it was
written to the database and returned in every API response that returns a job,
so a 600 MB config produced a 600 MB job record and a 600 MB reply. Each input
now records its filename and byte count; the text is held only while the file
is being parsed.

## 0.1.2 — 2026-09-06

### Round-trip verification now compares values, not just counts

Round-trip verification re-parsed the generated config and compared how *many*
rules, NATs, routes, objects and interfaces came back. Counting can only see
loss. It cannot see corruption: a generator that writes an interface address as
`198.51.100.0/28` instead of `198.51.100.2/28` still writes exactly one address,
so every count matched and the check reported PASS while the config was wrong.
That is precisely how the v0.1.0 interface-address bug shipped past its own
verification.

The review now also compares the **values** that must survive generation
verbatim — interface addresses, static routes (destination and next hop),
network object values and service object values — and names the specific values
that went missing, so the report points at something you can go and look at.
Values that appear only in the target are listed but never fail the check:
helper objects and split `tcp-udp` services are expected. Rule and NAT bodies
are deliberately excluded, because renaming and remapping there is the job.

**The new check immediately found two shipped defects in the converter itself:**

- **Interface addresses were masked when generating ASA and FortiOS.** The
  generators split the CIDR with `SplitCIDR`, which returns the *network*
  address, so `10.10.0.1/16` was emitted as `ip address 10.10.0.0 255.255.0.0`
  and `203.0.113.2/29` as `203.0.113.0` — a network address the device cannot
  even accept. The same bug was fixed on the parser side in v0.1.1; the
  generator side was never looked at, because the count check kept passing.
  Fixed with a new `fwir.SplitIfaceCIDR` that keeps the host octets. Subnet
  objects and routes genuinely want the network address and are unchanged.
- **Generated ASA put `!` comment lines inside interface blocks.** Aggregate
  interfaces emitted `! member …` notes between `interface Port-channel1` and
  its `ip address` line. `!` ends sub-mode on an ASA, so the device leaves
  interface configuration and never applies the address that follows. The notes
  now precede the block.

### Conversion is linear again

Three linear scans sat inside per-rule loops, which made a job quadratic in the
size of the rulebase: 1k rules took 0.7 s, 10k took 24 s, 20k took 86 s and 100k
would have taken about forty minutes.

- `namer.unique` restarted its `_2, _3, _4 …` collision probe from scratch on
  every call. Every rule in an ASA ACL carries the same ACL name, so the n-th
  name cost n lookups. The counter now resumes per base name; every candidate is
  still checked, so a source object that happens to be called `OUT_7` still
  wins its name.
- The PAN-OS parser rescanned the whole rule, NAT and address slices for every
  `set` line, and PAN-OS set format spreads one rule over many lines. It now
  keeps a per-context name index.
- The generators resolved every rule reference with `Objects.FindNet` /
  `FindSvc`, which scan. They now build one `fwir.ObjIndex` per context.

Measured end to end (parse → generate → re-parse → review) on the same 2 vCPU
box as the numbers above:

| rules | before | after |
|---|---|---|
| 1,000 | 0.7 s | 0.02 s |
| 10,000 | 24 s | 0.23 s |
| 20,000 | 86 s | 0.48 s |
| 100,000 | ≈ 40 min | 2.5 s |

`go test -bench BenchmarkPipeline ./engine/` reproduces the first three.

Behaviour is unchanged: same names, same output, same reports.

## 0.1.1 — 2026-08-27

- Interface addresses keep their host octets when parsed (`fwir.IfaceCIDRFromIPMask`);
  `198.51.100.2/28` was being stored as `198.51.100.0/28`. Affected all 20 directions.
  Release notes at the time were explicit that round-trip verification missed it
  because it compared counts rather than values — the check above closes that gap.

## 0.1.0 — 2026-08-20

- First release: five vendors, all 20 conversion directions, deep analysis,
  mapping, conversion, review with round-trip checks, two HTML reports.
