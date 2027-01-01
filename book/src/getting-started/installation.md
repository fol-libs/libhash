# Installation & Build Recipes

## Adding `libhash` as a Dependency

Declare `libhash` in your project's `build.fol`:

```fol
build.add_dep({
    alias = "libhash",
    source = "git",
    target = "git+https://github.com/fol-libs/libhash.git",
    version = "tag:v0.2.1",
});
```

Import the package in any FOL module:

```fol
use hash: pkg = {"libhash"};
```

Because `libhash` places all canonical public types in its root package
namespace (`libhash::*`), embed `hash::Digest32`, `hash::HashAlg`, and
`hash::HashError` directly in downstream record types rather than wrapping them
in `ali[exp]`.

## Local Development Recipes

`libhash` ships `.make.lua` recipes for `oslo make`:

```sh
oslo make fmt        # format all .fol sources
oslo make fmt-check  # verify formatting without modifying files
oslo make check      # typecheck and verify all 7 formal thm proofs
oslo make test       # compile and run all 9 test suites
oslo make verify     # fmt-check + check + test
oslo make build      # build release static library (.fol/install/lib/liblibhash.a)
oslo make clean      # remove .fol build artifacts
```

## Nix Development Shell

The repository includes `flake.nix` providing a matching `fol` toolchain (0.11.1 or newer):

```sh
nix develop --command oslo make verify
```
