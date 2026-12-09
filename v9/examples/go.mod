module github.com/otuschhoff/gokrb5/v9/examples

go 1.26.0

require (
	github.com/gorilla/sessions v1.4.0
	github.com/otuschhoff/gokrb5/v9 v9.0.0
)

require (
	github.com/gorilla/securecookie v1.1.2 // indirect
	github.com/jcmturner/gofork v1.7.6 // indirect
	golang.org/x/crypto v0.56.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)

// These examples are built from a repository checkout, against the local library.
replace github.com/otuschhoff/gokrb5/v9 => ..
