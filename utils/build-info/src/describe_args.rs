// The `git describe` arguments that name a build. Shared by `build.rs`,
// which stamps the result, and by the tests, which `include!` this file so
// they check the exact arguments the build uses.
//
// `--match` takes only release tags of this repository: `v` followed by a
// digit (`v0.1.0`). The history imported from the old per-component
// repositories carries tags such as `visaservice/v0.22.1` and
// `vsapi/v0.3.1`; they also begin with `v`, so a bare `v*` would let them
// name the build (org-zpr/zl-zipline#307).

/// Arguments to `git describe`, without the leading `git`.
const DESCRIBE_ARGS: [&str; 6] = [
    "describe", "--always", "--dirty", "--tags", "--match", "v[0-9]*",
];
