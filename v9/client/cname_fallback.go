package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	maxCNAMEHops         = 5
	maxDNSHostnameLength = 253
	maxDNSLabelLength    = 63
	hostBasedSPNParts    = 2
)

func (cl *Client) shouldAttemptCNAMEFallback(err error) bool {
	if cl == nil || cl.config == nil {
		return false
	}
	if cl.config.LibDefaults.DNSCanonicalizeHostnameMode() == config.DNSCanonicalizeFalse {
		return false
	}
	return isPrincipalUnknownError(err)
}

func isPrincipalUnknownError(err error) bool {
	kdcErr, ok := errors.AsType[messages.KRBError](err)
	return ok && kdcErr.ErrorCode == errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN
}

func (cl *Client) getServiceTicketCNAMEFallback(
	ctx context.Context,
	spn string,
	princ types.PrincipalName,
	explicitRealm string,
	origErr error,
) (messages.Ticket, types.EncryptionKey, error) {
	var emptyTicket messages.Ticket
	var emptyKey types.EncryptionKey

	service, host, ok := hostBasedSPN(princ)
	if !ok {
		return emptyTicket, emptyKey, origErr
	}

	resolver := cl.settings.resolverForCNAME()
	var visitedBuf [maxCNAMEHops + 1]string
	visited := append(visitedBuf[:0], host)
	var triedBuf [maxCNAMEHops]string
	tried := triedBuf[:0]
	current := host
	exhausted := true

	for range maxCNAMEHops {
		next, okHop, hopErr := cl.lookupNextCNAMEHop(ctx, resolver, current, spn, origErr, visited)
		if hopErr != nil {
			return emptyTicket, emptyKey, hopErr
		}
		if !okHop {
			exhausted = false
			break
		}
		visited = append(visited, next)

		candidatePrinc := types.PrincipalName{
			NameType:   princ.NameType,
			NameString: []string{service, next},
		}
		candidateSPN := candidatePrinc.PrincipalNameString()
		tried = append(tried, candidateSPN)

		tkt, skey, candErr := cl.getServiceTicketDirect(ctx, candidatePrinc, explicitRealm)
		if candErr == nil {
			cl.LogAttrs(
				ctx,
				slog.LevelInfo,
				"service ticket obtained via CNAME fallback",
				slog.String("spn", spn),
				slog.String("canonical_spn", candidateSPN),
			)
			return tkt, skey, nil
		}
		if !isPrincipalUnknownError(candErr) {
			return emptyTicket, emptyKey, fmt.Errorf("CNAME fallback for %s via %s failed: %w", spn, candidateSPN, candErr)
		}
		current = next
	}

	return emptyTicket, emptyKey, formatCNAMEFallbackError(spn, tried, exhausted, origErr)
}

func (cl *Client) lookupNextCNAMEHop(
	ctx context.Context,
	resolver CNAMEResolver,
	current, spn string,
	origErr error,
	visited []string,
) (string, bool, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", false, fmt.Errorf("CNAME fallback for %s cancelled: %w", spn, ctxErr)
	}
	target, lookupErr := cl.lookupCNAMEWithTimeout(ctx, resolver, current)
	if lookupErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", false, fmt.Errorf("CNAME fallback for %s cancelled: %w", spn, ctxErr)
		}
		cl.LogAttrs(
			ctx,
			slog.LevelWarn,
			"CNAME lookup failed during fallback",
			slog.String("host", current),
			slog.String("spn", spn),
			slog.Any("err", lookupErr),
		)
		return "", false, nil
	}
	next, valid := normalizeCanonicalHost(target)
	if !valid || next == current {
		return "", false, nil
	}
	if slices.Contains(visited, next) {
		return "", false, fmt.Errorf("CNAME fallback for %s detected loop at %s: %w", spn, next, origErr)
	}
	return next, true, nil
}

func (cl *Client) lookupCNAMEWithTimeout(
	ctx context.Context,
	resolver CNAMEResolver,
	host string,
) (string, error) {
	lookupCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		lookupCtx, cancel = context.WithTimeout(ctx, cl.settings.attemptTimeoutDuration())
		defer cancel()
	}
	target, err := resolver.LookupCNAME(lookupCtx, host)
	if err != nil {
		return "", fmt.Errorf("lookup CNAME for %s: %w", host, err)
	}
	return target, nil
}

func formatCNAMEFallbackError(spn string, tried []string, exhausted bool, origErr error) error {
	if len(tried) == 0 {
		return origErr
	}
	if exhausted {
		return fmt.Errorf(
			"CNAME fallback for %s exhausted %d hops (tried %s): %w",
			spn, maxCNAMEHops, strings.Join(tried, ", "), origErr,
		)
	}
	return fmt.Errorf(
		"CNAME fallback for %s (tried %s) failed: %w",
		spn, strings.Join(tried, ", "), origErr,
	)
}

func hostBasedSPN(princ types.PrincipalName) (string, string, bool) {
	if len(princ.NameString) != hostBasedSPNParts {
		return "", "", false
	}
	service := princ.NameString[0]
	if service == "" || strings.EqualFold(service, tgtServiceName) {
		return "", "", false
	}
	host, ok := normalizeCanonicalHost(princ.NameString[1])
	if !ok {
		return "", "", false
	}
	return service, host, true
}

func normalizeCanonicalHost(raw string) (string, bool) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", false
	}
	host := strings.TrimSuffix(raw, ".")
	if len(host) == 0 || len(host) > maxDNSHostnameLength {
		return "", false
	}
	if strings.HasPrefix(host, "[") || net.ParseIP(host) != nil {
		return "", false
	}
	host = strings.ToLower(host)
	for label := range strings.SplitSeq(host, ".") {
		if !isValidDNSLabel(label) {
			return "", false
		}
	}
	return host, true
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > maxDNSLabelLength {
		return false
	}
	if !isASCIIAlphaNum(label[0]) || !isASCIIAlphaNum(label[len(label)-1]) {
		return false
	}
	for i := 1; i < len(label)-1; i++ {
		c := label[i]
		if !isASCIIAlphaNum(c) && c != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}
