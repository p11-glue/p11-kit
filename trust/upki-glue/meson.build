# Build the upki-glue crate by calling out to cargo, in the same way as
# harfbuzz's src/rust: cargo produces a C-ABI static library
# (libupki_glue.a) which is linked into the p11-kit-trust module
# (libtrust.so).
#
# This deliberately does not use Meson's native Rust support
# (rust.workspace() from the 'rust' module), which reads this crate's
# dependencies from Cargo.lock and builds them itself: it does not run
# build scripts (build.rs), which are used extensively by serde and
# other dependencies of upki.  Cargo resolves and builds the whole
# workspace (see the Cargo.toml and Cargo.lock at the root of the source
# tree) on its own, so the target below is always considered stale and
# cargo takes care of rebuilding only what changed.

cargo_args = [
  '--package', 'upki-glue',
  '--lib',
  '--manifest-path', meson.current_source_dir() / 'Cargo.toml',
  '--target-dir', meson.current_build_dir(),
]

# Match cargo's build profile to meson's build type: the default 'dev'
# profile is used for debug and other unhandled build types, while
# optimized build types map to release-like profiles.  The
# 'debugoptimized' profile is defined in the Cargo.toml of the workspace
# root.
buildtype = get_option('buildtype')
if buildtype == 'release' or buildtype == 'minsize'
  cargo_args += ['--release']
elif buildtype == 'debugoptimized'
  cargo_args += ['--profile', 'debugoptimized']
endif

upki_glue_lib = custom_target(
  'upki_glue',
  input: ['Cargo.toml', 'src/lib.rs'],
  output: 'libupki_glue.a',
  build_always_stale: true,
  command: [
    cargo, 'build',
  ] + cargo_args + [
    '-Z', 'unstable-options',
    '--artifact-dir', meson.current_build_dir(),
  ],
)
