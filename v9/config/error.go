package config

import (
	"errors"
	"fmt"
)

var (
	// ErrUnsupportedDirective reports a krb5.conf directive that cannot be processed.
	ErrUnsupportedDirective = errors.New("unsupported krb5 config directive")
	// ErrInclude reports a failure while resolving an include or includedir directive.
	ErrInclude = errors.New("krb5 config include failed")
	// ErrIncludeCycle reports a cyclic include or includedir reference in krb5.conf.
	ErrIncludeCycle = errors.New("krb5 config include cycle detected")
	// ErrIncludeDepthExceeded reports an include chain deeper than the configured limit.
	ErrIncludeDepthExceeded = errors.New("krb5 config include depth exceeded")
	// ErrIncludeFileLimitExceeded reports more included files than the configured limit.
	ErrIncludeFileLimitExceeded = errors.New("krb5 config included file limit exceeded")
	// ErrConfigTooLarge reports a krb5.conf file or include set exceeding the configured size limit.
	ErrConfigTooLarge = errors.New("krb5 config file exceeds size limit")
	// ErrNotRegularFile reports a krb5.conf path that does not refer to a regular file.
	ErrNotRegularFile = errors.New("krb5 config path is not a regular file")
)

// Warning describes a non-fatal condition encountered while parsing krb5.conf,
// such as an unsupported legacy v4 section or an unresolved reader directive.
type Warning struct {
	Directive string
	Message   string
}

// String returns the warning message.
func (w Warning) String() string {
	return w.Message
}

// UnsupportedDirective error.
type UnsupportedDirective struct {
	directive string
	text      string
}

// Error implements the error interface for unsupported directives.
func (e UnsupportedDirective) Error() string {
	return e.text
}

// Directive returns the unsupported directive name when known (for example,
// "include", "includedir", or "module").
func (e UnsupportedDirective) Directive() string {
	return e.directive
}

// Unwrap returns ErrUnsupportedDirective so callers can match with errors.Is.
func (e UnsupportedDirective) Unwrap() error {
	return ErrUnsupportedDirective
}

// Invalid config error.
type Invalid struct {
	text string
}

// Error implements the error interface for invalid config error.
func (e Invalid) Error() string {
	return e.text
}

// InvalidErrorf creates a new Invalid error.
func InvalidErrorf(format string, a ...any) Invalid {
	return Invalid{
		text: fmt.Sprintf("invalid krb5 config "+format, a...),
	}
}
