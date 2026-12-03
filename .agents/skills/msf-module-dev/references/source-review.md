# Source and emitted-artifact review

Use this pass when creating a module, making a substantial change, reviewing submitted source, or assessing PR readiness. For a small fix, follow the changed behavior through its callers, state, cleanup, and generated output; unrelated refactoring is not required. For a new-module submission, read all submitted Ruby, supporting native or script source, build inputs, specs, and documentation. Validators and live success are separate evidence.

## Responsibilities and reuse

Map the module's responsibilities before choosing file boundaries. Keep metadata, options, targets/actions, reporting decisions, and top-level `check`/`run`/`exploit` orchestration in the module. Search the current `lib/msf`, `lib/rex`, `lib/metasploit`, declared dependencies, neighboring modules, and related work for existing clients, parsers, authentication helpers, artifact builders, and other supporting capabilities.

Reuse or extend a suitable component. If none fits, place a cohesive supporting capability in a focused library or mixin when practical; it may initially have one consumer. Record the gap and chosen boundary. Similar modules are a reason to compare contracts, not permission to copy their implementations. Keep vulnerability-specific sequencing and ownership decisions explicit at the caller.

Do not extract solely to reduce line count, group unrelated helpers in a utility module, or promote unstable exploit-specific internals into a broad public API. For an extraction, preserve include order, visibility, constants, state, return shapes, exceptions, and cleanup ownership. Document public methods and add meaningful `spec/lib` coverage. Prove behavior before removing prior coverage. See [review-qa.md](./review-qa.md) for the runtime matrix.

## Explain the exploit mechanics

Review the code from the perspective of a maintainer who knows Metasploit but has not read the original research. Use clear names and small cohesive methods. Add nearby explanations for decisions whose reason cannot be recovered from the code: required offsets or traversal depth, fixed filenames and paths, protocol/ABI constants, unusual encoding, compatibility workarounds, races, ownership checks, and ordering needed for recovery.

Explain why the constraint exists, what breaks if it changes, and its source when available. For native code, cover non-obvious syscall/ABI values, loader requirements, exported symbols, build flags, and relationships between the Ruby builder and compiled output. Prefer named constants where they improve clarity. Do not invent a rationale; verify it against target source, a format specification, or retained evidence. Comments that merely narrate each statement do not help. There is no comment quota or maximum module length.

## Inspect emitted artifacts

Trace each target-visible surface: request bodies and metadata, email/calendar documents, generated code and command lines, uploaded files, temporary names, proof markers, recovery artifacts, and compiled binary strings/symbols. Inspect the actual generated representation, including decoding or compiling it where necessary; searching Ruby source alone can miss encoded literals and template substitutions.

For each significant fixed value, establish whether it is:

- required by the vulnerable primitive, protocol, file format, ABI, or runtime;
- operator-supplied configuration that should remain under operator control;
- a local-only implementation/build label that never reaches the target; or
- an unnecessary target-visible constant that can be generated per run.

Preserve required values and explain their role nearby. Generate other application-visible names and identifiers using current Framework helpers when the target permits it. A random suffix does not remove a distinctive fixed prefix. Use `Faker` for realistic application data and specify the runtime language for `Rex::RandomIdentifier::Generator`. Respect reserved words, runtime object properties, length limits, character sets, escaping, and relationships between producer, parser, proof, and cleanup. Do not mechanically rename every string or claim that randomized output is undetectable.

After changing emitted values, exercise the actual consumer and cleanup paths. For example, compile and inspect a native artifact before testing its real loader; parse a generated document and exercise the affected application path. An isolated syntax check or mocked acknowledgement establishes only the behavior it directly tests.

## Completion evidence

Keep an appropriately sized review record with the source revision or dirty-file hashes, affected file/method or lines, finding, supporting evidence, disposition, and validation required after a fix. Include the architecture/reuse decision, non-obvious constraints reviewed, and emitted-artifact observations; record concrete examples rather than a bare checklist of passes. A short note is sufficient for a small change.

Report remaining material findings before saying a module is ready. Distinguish a completed source review from static validators and live behavior tests. Reopen affected findings after implementation changes, and bind test claims to the final source state as described in [review-qa.md](./review-qa.md). When reviewing several modules, report each module's status instead of extending one module's results to the batch.
