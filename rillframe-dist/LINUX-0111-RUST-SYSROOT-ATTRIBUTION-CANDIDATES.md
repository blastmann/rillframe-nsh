# Rust sysroot attribution candidates for the frozen Linux CLI

The exact actual Linux CLI material observation identifies 14 Rust sysroot archive rows.
The earlier linked source supplement binds all 14 exact observations to the official same-release
Rust source commit and library lock, without treating that source lock as a compiled-member proof.
This companion makes the conservative candidate notice inventory explicit for all eight registry
packages and six workspace packages. No new toolchain, Cargo build, relink or release is performed.

* adler2 2.0.1, hashbrown 0.17.1, memchr 2.8.3 and miniz_oxide 0.9.1 exactly match the actual
  frozen application registry graph archive hashes. All eleven original source notice objects
  were rehashed from the actual hosted artifact and are retained in this companion ZIP.
* addr2line 0.27.1, gimli 0.34.0, object 0.39.1 and rustc-demangle 0.1.28 are exact Rust-only
  registry archive source candidates from the official Rust library lock. All four actual source
  archives (770203 bytes) and their eight root notice objects are retained in the earlier
  content-addressed linked-source supplement. Their exact package license expressions and notice
  digest rows are referenced here. No alternate version or blanket license election.
* alloc, core, panic_unwind, std and std_detect exact source manifests declare MIT OR Apache-2.0.
  The actual compiler_builtins package manifest (not its containing workspace manifest) declares
  MIT AND Apache-2.0 WITH LLVM-exception AND (MIT OR Apache-2.0). Its exact LICENSE.txt and
  LLVM exception are retained. The official root copyright, Apache/MIT terms and REUSE metadata
  are referenced from the earlier supplement, and the exact in-tree metadata identifies five
  library-specific attribution entries. Preserve Unicode-3.0 terms for core unicode data,
  Crossbeam attribution for std sync/mpmc, and the BSD-2-Clause Fuchsia source attribution
  conservatively even if the actual Linux target might not compile that file.
* Exact source submodule notice candidates for Rust backtrace-rs, LLVM compiler-rt and libunwind
  are retained against the official Git submodule revisions. This is source attribution coverage,
  not a claim that those native components all contributed observed compiled members. Review
  actual native/generated/vendor source correspondence separately.

## Official generated report: supplementary only

A read-only observation of the already-installed official Rust 1.99.1 Windows host found
COPYRIGHT-library.html, 1499465 bytes, SHA-256
5647be074c8edf7339fd863055923a8fc80bc5610a8d4661ec3b767b9d392c27.
Its same release channel manifest SHA-256 48419307eb32e389a25ac360b6bccd4d196f3c4f35ce9d67a223319eff017c6c
matches the actual Linux producer's original report. The report is retained only as a compressed
public source notice object; the manifest gives its digest and exact observed origin. It is not
the Linux host report or exact same binary artifact.

The official generator source at actual compiler commit 58cf8f9c35b355199727627d07ae34a4e2846d67
uses a common fixed vendor manifest list (library/Cargo.toml and library/stdarch/Cargo.toml),
filters source paths under library, and calls Cargo MetadataCommand without a filter-platform
parameter; it includes in-tree license metadata and normalizes CRLF to LF. This is a target-
independent source inventory design, not a proof that a particular installed output has identical
bytes or includes every exact current Linux dependency. In fact, only three of the eight exact
current Rust registry versions have matching package headings in this observed report:
gimli 0.34.0, hashbrown 0.17.1 and rustc-demangle 0.1.28. The report has memchr 2.8.0,
not the current 2.8.3; the other four exact versions lack matching headings. Preserve report
as supplementary only. Exact current source-lock and archive notices above supply the missing
version attribution rather than replacing them with the report's older source terms.

The attached compact ZIP contains the actual generated report and five exact generator source
files, additional official native/Unicode/BSD/exception notice candidates, and rehashed existing
actual registry notice objects. All source grants and copyright statements are taken from exact
source, not invented. This companion does not elect any alternative license, claim every native
object's source contribution, establish CRT package provenance, or approve distribution.
Current Linux report identity and complete report coverage are explicitly false, as are rights,
release and consumer-default authorization.
