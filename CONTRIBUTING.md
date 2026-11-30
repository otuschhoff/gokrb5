# Contribution Guide to gokrb5

If you're reading this then I guess you are interested in contributing to gokrb5 which is brilliant!
Thank you for your interest and taking the time to read this guide.

The information below should help you successfully contribute and by following these guidelines you are expressing the 
respect you have for the project and other contributors.

In return I will endeavour to respond promptly to issues and pull requests but please have patience as I do this in my 
spare time. Therefore it can take a few weeks for me to get round to some items.

A variety of contribution types are welcome:
* Raising bug reports.
* Suggesting enhancements.
* Updating and adding to documentation.
* Fixing bugs.
* Coding enhancements.
* Extending test coverage.

This project is not intended to be a support forum for general Kerberos issues and troubleshooting specific environment 
configurations.

## Ground Rules

Above all, be respectful and considerate of others. This means:
* Assume miss-communication is mistake not malice.
* Be patient. Many of those contributing are doing this out of good will and in their own time.
If something is really important to you, describe why and what the impact is so that others can understand and relate to 
it.
* Provide feedback in a constructive manner.

### Code Contribution Ground Rules

When contributing code please adhere to these responsibilities:
* Create issues (if one does not already exist) for any changes and enhancements that you wish to make.
Discuss how you intend to fix the bug or implement the enhancement to give the community a chance to comment and get us 
to the best solution.
* Do not create any new packages unless absolutely necessary.
* Do not alter the existing exported functions and constants unless absolutely necessary. 
This would require a major (vX.\_.\_) version update.
* Only add new exported functions and constants if absolutely necessary. 
This would require a minor (v\_.X.\_) version update.
* Keep your code platform agnostic.
* Ensure that any functions added or updated are covered by tests.
* Ensure tests pass.
* Ensure godoc comments are created or updated as required for any new or updated code.
* Ensure your contributions pass the full v8 golangci-lint gate described below.
* Do not use external package dependencies.  
As gokrb5 is designed to be a core library used in other applications it is best to avoid dependencies the project has 
no control over, other than the Go standard library, as issues with any dependency could have large knock on effects.
* Provide useful commit messages.
* Pull requests must address one issue only and keep to the scope of the issue. This makes it easier to review and merge, so your contribution will get
incorporated faster this way.
* Pull requests must have a message obeying this format:
```
<short summary starting with a verb in lowercase and less than 50 characters>

More detailed explanatory text. This should reference the related issue.
```
This to adhere to the [git best practice](https://git-scm.com/book/en/v2/Distributed-Git-Contributing-to-a-Project) and
mirror the [contribution guidelines for the Go standard library](https://golang.org/doc/contribute.html).
An Example:
```
update to the godoc comments for the function Blah

The godoc comments to function subpkg.Blah have been updated to make it
clearer as to what the function is for.
```

### Issue Raising Ground Rules
A good rule of thumb: The easier you make it for the reader of an issue to help the more help you'll get.

#### Bugs
When raising bugs please include the following items in your issue:
* The version of gokrb5 being used (vX.Y.Z or master or branch name).
* The version of Go being used (output of the ```go version``` command is handy).
* Details of the environment in which you are seeing the issue. For example, what is being used as the KDC,
what the krb5.conf contains, etc.
* Details on how to re-create the issue.
* Details on what you are experiencing that indicates the issue.
* What you expected to see.
* In which gokrb5 package(s) you think the issue arises from.
* If the bug relates to compliance with an RFC please specify the RFC number and section you are referring to.

#### Enhancements 
When raising enhancement requests or suggestions please include the following:
* What the enhancement is or would do.
* Why you need the enhancement or why you think it would be a good idea.
* Any suggestions you may have on how to implement.

## Tips

### Code quality and refactoring

[The v8 refactoring roadmap](docs/design/refactoring.md) is the single source of
truth for v8 code-quality findings, historical review results, and phased work.
Root-module v7 refactoring is out of scope. Do not create a parallel review
backlog. The shared lint runner and CI lint only v8.

The root and `v8` directories are separate Go modules. `go test ./...` at the
root does not include `v8`; the modules retain separate test workflows.
The canonical policy is [.golangci.yml](.golangci.yml); the broader
[.golangci-report.yml](.golangci-report.yml) is advisory.
Both profiles include NilAway for `github.com/otuschhoff/gokrb5/v8` and its tests.

Use Go 1.26.11 and `jq` for linting (this does not raise either module's minimum
Go version). Build the pinned golangci-lint 2.15.0 and NilAway adapter specified in
[.custom-gcl.yml](.custom-gcl.yml); a stock binary cannot run the custom linter:

```sh
export GOTOOLCHAIN=go1.26.11
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
"$(go env GOPATH)/bin/golangci-lint" custom --destination "$PWD/.bin"

# Required full canonical check; any finding fails the gate.
LINT_REPORT_DIR=lint-reports bash scripts/lint.sh full
# Broader advisory assessment (not a replacement for the canonical policy).
LINT_REPORT_DIR=lint-reports bash scripts/lint.sh report
# Optional local diagnostic limited to changed lines.
git fetch origin main
bash scripts/lint.sh new "$(git merge-base HEAD origin/main)"
```

Stage new Go files before the local changed-code check so the Git diff includes
them. Set `GOLANGCI_LINT` to use an existing compatible custom binary.
The runner exits 0 for no findings, 1 for findings, and above 1 for failures
such as invalid configuration or a linter that could not run.
Never add blanket exclusions, lower thresholds, or apply repository-wide
`--fix` to make a focused change pass. Suppressions must name the linter and
explain a verified false positive or protocol requirement.

The [Lint workflow](.github/workflows/lint.yml) runs both profiles on v8 on
pushes, pull requests, weekly schedules, and manual dispatches. It uploads
uncapped JSON and text reports. Canonical findings fail the job anywhere in
v8, even on untouched lines. Supplemental findings are advisory; tooling or
configuration failures fail the job for either profile.
When changing workflow dependencies, use JavaScript actions that declare
Node.js 24 or newer in their action metadata.
Repository administrators should require the `golangci-lint` status check in
branch protection; adding a workflow alone cannot enforce merge restrictions.

### Running Tests
Running the tests without any particular switches runs only the unit tests.

It is recommended to run tests with the ```-race``` argument.

Set `INTEGRATION=1` to enable tests that use the KDC, HTTP, and DNS fixtures.
The separate v8 MIT command suite also requires the `interop` build tag.
The Linux CI jobs run the MIT tests and examples with
[`with-integration-dns.sh`](scripts/with-integration-dns.sh), which gives the
test process tree its own fixture resolver without changing runner DNS.
There are vagrant and docker resources available to spin up these network services. See the
[readme](https://github.com/otuschhoff/gokrb5/blob/master/testenv/README.md) in the testenv directory for instructions.

### Measuring v8 heap allocations

From the repository root, run the offline benchmarks against the existing test
fixtures. They require no KDC, network connection, or downstream application
once the Go toolchain and module dependencies are cached. Hex decoding happens
outside the measured loop; each iteration decodes the wire-format bytes into a
fresh result. These benchmarks measure individual decode operations, not a
full authentication exchange or memory retained after a request.

```sh
export GOWORK=off GOTOOLCHAIN=go1.26.11
go -C v8 test -p=1 -cpu=1 -run='^$' -bench=. -benchmem -count=8 \
  -benchtime=250ms ./credentials ./pac ./spnego
```

Reference measurements (Go 1.26.11, Linux/amd64, QEMU Virtual CPU version 2.5+,
one logical CPU; both allocation metrics matched in all eight runs):

| Benchmark | allocs/op | B/op |
|---|---:|---:|
| `BenchmarkCCacheUnmarshal/V4TGT` | 19 | 1,000 |
| `BenchmarkCCacheUnmarshal/V4ServiceTicket` | 48 | 2,656 |
| `BenchmarkKerbValidationInfoUnmarshal/MicrosoftExample` | 59 | 2,608 |
| `BenchmarkKerbValidationInfoUnmarshal/TestRealm` | 30 | 1,360 |
| `BenchmarkUnmarshalNegToken/Init` | 43 | 2,640 |
| `BenchmarkUnmarshalNegToken/Resp` | 21 | 824 |

These are reference measurements, not CI limits. Compare like-for-like: use
the same fixture, toolchain, architecture, and build flags.

To find where allocations occur, profile one fixture at a time in a separate
run. For example:

```sh
profile_dir=$(mktemp -d)
go -C v8 test -cpu=1 -run='^$' \
  -bench='^BenchmarkKerbValidationInfoUnmarshal$/^MicrosoftExample$' \
  -benchtime=10000x -memprofile="$profile_dir/pac.prof" \
  -o "$profile_dir/pac.test" ./pac
go tool pprof -alloc_objects -top "$profile_dir/pac.test" "$profile_dir/pac.prof"
go tool pprof -alloc_space -top "$profile_dir/pac.test" "$profile_dir/pac.prof"
```

`alloc_objects` ranks sites by the sampled count of objects allocated;
`alloc_space` ranks them by bytes. Profiles include test harness and fixture
setup, so use `-benchmem` for per-operation totals. The original profiles
identified the following allocation sources before the cache and PAC changes:

| Fixture | Main allocation sources |
|---|---|
| Credential cache with service ticket | `bytes.NewReader` was the largest single source by both count and bytes. |
| PAC Microsoft validation info | NDR `parseTags`, including its inlined loop, accounted for about 62% of objects and 69% of bytes. |
| SPNEGO Init | ASN.1 field parameter parsing (including string splitting) accounted for about 58% of objects; reflection-backed array allocation was the largest single source of bytes. |
