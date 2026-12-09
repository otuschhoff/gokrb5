package krbcli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/ntstatus"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

// KDCError returns the KDC error embedded in err, if any.
func KDCError(err error) (messages.KRBError, bool) {
	return errors.AsType[messages.KRBError](err)
}

// ErrorText maps common library and KDC failures to MIT-compatible text.
func ErrorText(err error) string {
	if err == nil {
		return ""
	}
	if kdcErr, ok := KDCError(err); ok {
		if text := kdcErrorText(kdcErr); text != "" {
			return appendNTStatus(text, err)
		}
	}
	text := err.Error()
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "failed sending"),
		strings.Contains(lower, "cannot find kdc"),
		strings.Contains(lower, "connection refused"),
		strings.Contains(lower, "i/o timeout"):
		return "Cannot contact any KDC for requested realm"
	case strings.Contains(lower, "incorrect password") || strings.Contains(lower, "integrity"):
		return "Password incorrect"
	}
	return appendNTStatus(text, err)
}

func kdcErrorText(err messages.KRBError) string {
	switch err.ErrorCode {
	case errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN:
		return "Client not found in Kerberos database"
	case errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN:
		return "Server not found in Kerberos database"
	case errorcode.KDC_ERR_KEY_EXPIRED:
		return "Password has expired"
	case errorcode.KDC_ERR_PREAUTH_FAILED, errorcode.KRB_AP_ERR_BAD_INTEGRITY:
		return "Password incorrect"
	case errorcode.KRB_AP_ERR_SKEW:
		return "Clock skew too great"
	case errorcode.KDC_ERR_ETYPE_NOSUPP:
		return "KDC has no support for encryption type"
	case errorcode.KDC_ERR_CLIENT_REVOKED:
		return "Clients credentials have been revoked"
	default:
		return err.EText
	}
}

// InitialCredentialErrorText adds the principal and realm context emitted by
// MIT kinit when acquiring initial credentials.
func InitialCredentialErrorText(err error, principal, realm string) string {
	if kdcErr, ok := KDCError(err); ok && kdcErr.ErrorCode == errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN {
		return appendNTStatus(fmt.Sprintf("Client '%s' not found in Kerberos database", principal), err)
	}
	text := ErrorText(err)
	if text == "Cannot contact any KDC for requested realm" {
		return fmt.Sprintf("Cannot contact any KDC for realm '%s'", realm)
	}
	return text
}

func appendNTStatus(text string, err error) string {
	type ntStatusProvider interface {
		error
		NTStatus() (ntstatus.Code, bool)
	}
	if provider, ok := errors.AsType[ntStatusProvider](err); ok {
		if status, hasStatus := provider.NTStatus(); hasStatus {
			return fmt.Sprintf("%s: %s (0x%08X)", text, status, uint32(status))
		}
	}
	return text
}
