# libhash

Pure-FOL cryptographic and non-cryptographic hashing, MAC, KDF, and checksum library with companion CLI. Zero external dependencies beyond FOL's bundled `std`.

## Usage

In `build.fol`:

```fol
build.add_dep({
    alias = "libhash",
    source = "git",
    target = "git+https://github.com/fol-libs/libhash.git",
    version = "tag:v0.1.0",
});
```

## Commands

Build recipes live in `.make.lua` for [oslo](https://github.com/termworks/oslo):

```sh
oslo make fmt       # format all FOL files
oslo make check     # typecheck and verify proofs
oslo make test      # run test suite
oslo make verify    # fmt-check + check + test
oslo make build     # build static library + CLI into .fol/install/
```

## License

MIT. See [LICENSE](LICENSE).
